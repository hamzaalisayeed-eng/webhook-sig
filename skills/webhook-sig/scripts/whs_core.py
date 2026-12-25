"""Providers, input files, secrets, signing and verification for whsig.py."""
import base64
import binascii
import datetime
import hashlib
import hmac
import json
import os
import re
import time
import urllib.parse

MAX_BODY = 25 * 1024 * 1024
MAX_TEXT = 1024 * 1024
DEFAULT_TOLERANCE = 300
HERE = os.path.dirname(os.path.abspath(__file__))


class InputError(Exception):
    """A problem with what the user supplied. Shown without a traceback, exit code 2."""


# ---------------------------------------------------------------- providers

def load_providers():
    with open(os.path.join(HERE, "providers.json"), encoding="utf-8") as f:
        return json.load(f)["providers"]


SPEC_DEFAULTS = {
    "aliases": [], "algorithm": "sha256", "encoding": "hex", "secret": "utf8", "timestamp_header": None,
    "timestamp_unit": "s", "body_timestamp": None, "id_header": None, "needs": [], "tolerance_seconds": None,
    "tolerance_source": None, "dedupe": None, "detect": [], "doc": None, "source_code": None, "notes": [],
}
FIELDS = {"body", "timestamp", "id", "url", "hubspot_url", "method", "form"}


def check_spec(raw):
    """Validates a user-written provider description (--spec) and fills in defaults."""
    if not isinstance(raw, dict):
        raise InputError("the provider spec must be a JSON object")
    unknown = set(raw) - set(SPEC_DEFAULTS) - {"id", "name", "signature_headers", "format", "signed", "checked"}
    if unknown:
        raise InputError("unknown keys in the provider spec: " + ", ".join(sorted(unknown)))
    p = dict(SPEC_DEFAULTS, id="custom", name="custom provider")
    p.update(raw)
    heads = p.get("signature_headers")
    if not (isinstance(heads, list) and heads and all(isinstance(h, str) for h in heads)):
        raise InputError("spec: signature_headers must be a list of header names")
    if not isinstance(p.get("signed"), str) or "{body}" not in p["signed"] and "{form}" not in p["signed"]:
        raise InputError("spec: signed must be a template containing {body}, for example \"{timestamp}.{body}\"")
    bad = set(re.findall(r"\{(\w+)\}", p["signed"])) - FIELDS
    if bad:
        raise InputError("spec: unknown fields in signed: " + ", ".join(sorted(bad)))
    for key, allowed in (("algorithm", ("sha1", "sha256", "sha384", "sha512")), ("encoding", ("hex", "base64")),
                         ("secret", ("utf8", "base64", "hex")), ("timestamp_unit", ("s", "ms", "iso"))):
        if p[key] not in allowed:
            raise InputError("spec: %s must be one of %s" % (key, ", ".join(allowed)))
    fmt = p.get("format") or {"type": "prefix", "prefix": ""}
    needed = {"prefix": ("prefix",), "list": ("separator", "prefix"),
              "pairs": ("separator", "signature_key", "timestamp_key")}
    if not isinstance(fmt, dict) or fmt.get("type") not in needed or \
            any(not isinstance(fmt.get(k), str) for k in needed[fmt["type"]]):
        raise InputError("spec: format needs a type of prefix, list or pairs, with its fields")
    if fmt["type"] != "prefix" and not fmt["separator"]:
        raise InputError("spec: format.separator must not be empty")
    p["format"] = fmt
    if "{timestamp}" in p["signed"] and fmt["type"] != "pairs" and not p["timestamp_header"]:
        raise InputError("spec: {timestamp} is signed but timestamp_header is not set")
    if "{id}" in p["signed"] and not p["id_header"]:
        raise InputError("spec: {id} is signed but id_header is not set")
    p["needs"] = ["url"] if re.search(r"\{(hubspot_)?url\}", p["signed"]) else []
    return p


def find_provider(name, spec_path=None):
    if spec_path:
        try:
            return check_spec(json.loads(decode_text(read_limited(spec_path, MAX_TEXT, "the --spec file"))))
        except ValueError:
            raise InputError("the --spec file is not valid JSON")
    wanted = name.lower()
    for p in load_providers():
        if wanted == p["id"] or wanted in p["aliases"]:
            return p
    raise InputError("unknown provider (value not shown). Run `whsig.py providers` for the list, or describe it with --spec")


def scheme(p):
    return json.dumps([p[k] for k in ("format", "signed", "algorithm", "encoding", "secret", "timestamp_header")])


def detect_providers(headers):
    """Providers whose signature header is present; a second matching header settles ties."""
    found = [(sum(1 for h in p["detect"] if headers.get(h)), p) for p in load_providers()
             if any(headers.get(h) for h in p["signature_headers"])]
    return [p for n, p in found if n] or [p for _, p in found]


# ---------------------------------------------------------------- input files

def read_limited(path, limit, what):
    """Reads a whole file. Messages name the option and not the path, which may be a secret pasted in the wrong place."""
    try:
        size = os.path.getsize(path)
        if size > limit:
            raise InputError("%s is %d bytes; the limit is %d" % (what, size, limit))
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except (OSError, ValueError) as e:
        raise InputError("cannot read %s: %s (path not shown)" % (what, getattr(e, "strerror", None) or "bad path"))
    if len(data) > limit:
        raise InputError("%s is larger than the limit of %d bytes" % (what, limit))
    return data


def decode_text(data):
    """Text files written by PowerShell are often UTF-16 or start with a BOM."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class Headers:
    """Case-insensitive, keeps duplicates, and accepts CGI-style names (HTTP_X_FOO)."""

    def __init__(self, pairs=()):
        self.pairs, self.notes = [], []
        for name, value in pairs:
            clean = name.strip()
            if re.match(r"^HTTP_[A-Z0-9_]+$", clean):
                clean = clean[5:].replace("_", "-")
                self.notes.append("CGI-style header names were mapped back to HTTP names")
            self.pairs.append((clean, str(value).strip()))
        self.notes = sorted(set(self.notes))

    def all(self, name):
        n = name.lower()
        return [v for k, v in self.pairs if k.lower() == n]

    def get(self, name):
        values = self.all(name)
        return values[0] if values else None

    def names(self):
        return [k for k, _ in self.pairs]


REQUEST_LINE = re.compile(r"^([A-Z]+) (\S+)(?: HTTP/[\d.]+)?$")


def parse_headers(data):
    """Returns (Headers, method, target). Accepts raw header lines or JSON."""
    text = decode_text(data)
    if text.lstrip()[:1] in ("{", "["):
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            raise InputError("the headers file looks like JSON but does not parse")
        if isinstance(obj, dict) and isinstance(obj.get("headers"), (dict, list)):
            obj = obj["headers"]
        pairs = []
        items = obj.items() if isinstance(obj, dict) else obj
        for item in items:
            if isinstance(item, dict) and "name" in item:
                item = (item["name"], item.get("value", ""))
            if not (isinstance(item, (tuple, list)) and len(item) == 2):
                raise InputError("the headers JSON must be an object, or a list of [name, value] pairs")
            values = item[1] if isinstance(item[1], list) else [item[1]]
            pairs += [(str(item[0]), v) for v in values]
        return Headers(pairs), None, None
    pairs, method, target = [], None, None
    for number, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"^[<>] ?", "", line)  # curl -v output
        if not line.strip():
            continue
        m = REQUEST_LINE.match(line.strip())
        if m and not pairs:
            method, target = m.groups()
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip() or " " in name.strip():
            raise InputError("the headers file has a line that is not `Name: value` (line %d, not shown)" % number)
        pairs.append((name, value))
    return Headers(pairs), method, target


class Request:
    def __init__(self, body, headers, method="POST", url=None):
        self.body, self.headers, self.method, self.url = body, headers, method or "POST", url


def load_request(body_path=None, headers_path=None, request_path=None, method=None, url=None):
    if request_path:
        if body_path or headers_path:
            raise InputError("use either --request, or --body with --headers")
        raw = read_limited(request_path, MAX_BODY, "the --request file")
        cuts = [(raw.find(s), len(s)) for s in (b"\r\n\r\n", b"\n\n") if raw.find(s) >= 0]
        if not cuts:
            raise InputError("the --request file has no blank line between headers and body")
        at, size = min(cuts)
        head, body = raw[:at], raw[at + size:]
        headers, m, _ = parse_headers(head)
    else:
        if not body_path or not headers_path:
            raise InputError("give --body and --headers, or --request")
        body = read_limited(body_path, MAX_BODY, "the --body file")
        headers, m, _ = parse_headers(read_limited(headers_path, MAX_TEXT, "the --headers file"))
    if not headers.pairs:
        raise InputError("no headers found")
    return Request(body, headers, check_method(method) or m, check_url(url))


# ---------------------------------------------------------------- secrets

class Secret:
    """Holds key material. repr and str never show it."""

    def __init__(self, label, value):
        self.label, self.value = label, value

    def __repr__(self):
        return "<Secret %s, %d bytes>" % (self.label, len(self.value))


def parse_env_file(path):
    out = {}
    for line in decode_text(read_limited(path, MAX_TEXT, "the --env-file")).splitlines():
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$", line)
        if not m:
            continue
        value = m.group(2)
        if len(value) > 1 and value[0] in "'\"" and value.find(value[0], 1) > 0:
            value = value[1:value.find(value[0], 1)]
        else:
            value = re.split(r"\s+#", value)[0]
        out[m.group(1)] = value
    return out


def read_env(name, table):
    value = table.get(name, os.environ.get(name))
    if value is None:
        # A secret pasted in place of a variable name must not be echoed back.
        shown = name if re.match(r"^(?=.{1,64}$)[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$", name) else \
            "(name not shown: it does not look like a variable name)"
        raise InputError("environment variable %s is not set%s" % (shown, " in the environment or --env-file" if table else ""))
    return value.encode("utf-8", "surrogateescape")


def load_secrets(env_names=(), files=(), env_file=None):
    table = parse_env_file(env_file) if env_file else {}
    secrets = []
    for name in env_names or ():
        secrets.append(Secret("env:" + name, read_env(name, table)))
    for path in files or ():
        data = read_limited(path, 64 * 1024, "a --secret-file")
        if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[:3] == b"\xef\xbb\xbf":
            data = decode_text(data).encode("utf-8")
        if data.endswith(b"\n"):  # editors add one; it is not part of the secret
            data = data[:-2] if data.endswith(b"\r\n") else data[:-1]
        secrets.append(Secret("file:" + os.path.basename(path), data))
    if not secrets:
        raise InputError("name the secret with --secret-env NAME or --secret-file PATH (never put it on the command line)")
    if len(secrets) > 10:
        raise InputError("at most 10 secrets at a time: this tool compares the ones you hold, it does not search for unknown ones")
    for s in secrets:
        if not s.value.strip():
            raise InputError("%s is empty" % s.label)
    return secrets


def b64(data):
    """Lenient base64 (missing padding, URL-safe alphabet). None if it is not base64."""
    text = data.strip().replace(b"-", b"+").replace(b"_", b"/")
    try:
        return base64.b64decode(text + b"=" * (-len(text) % 4), validate=True) or None
    except (binascii.Error, ValueError):
        return None


def derive_key(p, value):
    """The key as the provider's scheme uses it, or None if the secret has the wrong form."""
    if p["secret"] == "utf8":
        return value
    value = value.strip()
    if p["secret"] == "hex":
        try:
            return binascii.unhexlify(value)
        except (binascii.Error, ValueError):
            return None
    return b64(value[6:] if value.startswith(b"whsec_") else value)


# ---------------------------------------------------------------- signed content

def form_pairs(body):
    text = body.decode("utf-8", "surrogateescape")
    return urllib.parse.parse_qsl(text, keep_blank_values=True, errors="surrogateescape")


def twilio_form(pairs):
    """Names sorted, values sorted and de-duplicated within a name, all concatenated."""
    out = "".join(k + v for k, v in sorted(set(pairs)))
    return out.encode("utf-8", "surrogateescape")


def is_form(req):
    return "x-www-form-urlencoded" in (req.headers.get("Content-Type") or "").lower()


HUBSPOT = {"%3A": ":", "%2F": "/", "%3F": "?", "%40": "@", "%21": "!", "%24": "$", "%27": "'", "%28": "(",
           "%29": ")", "%2A": "*", "%2C": ",", "%3B": ";"}


def hubspot_url(url):
    path, sep, query = url.partition("?")
    return path + sep + re.sub("|".join(HUBSPOT), lambda m: HUBSPOT[m.group()], query)


def check_url(url, what="--url"):
    """Refuses URLs that cannot be split, so later code can rely on them."""
    if url is None:
        return None
    try:
        u = urllib.parse.urlsplit(url)
        good = u.scheme.lower() in ("http", "https") and u.hostname and (u.port or 1) and not re.search(r"[\s\x00-\x1f]", url)
    except ValueError:
        good = False
    if not good:
        raise InputError("%s is not a valid http or https URL" % what)
    return url


def check_method(method):
    if method and not re.match(r"^[A-Za-z]{1,20}$", method):
        raise InputError("--method must be a word such as POST")
    return method


def check_header_value(value, what):
    if value is not None and not re.match(r"^[\x20-\x7e]+$", value):
        raise InputError("%s must be printable ASCII on one line" % what)
    return value


def mask_url(url):
    return re.sub(r"//[^/@]*@", "//***@", url) if url else url


def url_with_port(url, port):
    """port None removes it, a number sets it."""
    u = urllib.parse.urlsplit(url)
    host = u.netloc.rsplit("@", 1)[-1]
    auth = u.netloc[:len(u.netloc) - len(host)]
    host = re.sub(r":\d*$", "", host)
    return urllib.parse.urlunsplit(u._replace(netloc=auth + host + (":%d" % port if port else "")))


def url_port(url):
    try:
        return urllib.parse.urlsplit(url).port
    except ValueError:
        raise InputError("the URL has an invalid port")


def signed_bytes(template, body, timestamp=None, id=None, url=None, method="POST", form=b""):
    """Fills a template. Returns None if a value it needs is missing."""
    out = b""
    for part in re.split(r"(\{\w+\})", template):
        if part[:1] != "{":
            out += part.encode()
            continue
        value = {"body": body, "timestamp": timestamp, "id": id, "method": method, "form": form, "url": url,
                 "hubspot_url": hubspot_url(url) if url else None}[part[1:-1]]
        if value is None:
            return None
        out += value if isinstance(value, bytes) else value.encode("utf-8", "surrogateescape")
    return out


def algorithm_for(p, headers):
    """Twilio names a non-default algorithm in a header. Returns (algorithm, problem)."""
    if p["id"] == "twilio":
        m = re.search(r"algorithm\s*=\s*([\w-]+)", headers.get("X-Twilio-Webhooks-Signature-Settings") or "")
        if m:
            algo = {"HMAC_SHA1": "sha1", "HMAC_SHA256": "sha256"}.get(m.group(1).upper())
            return algo or p["algorithm"], None if algo else "unsupported algorithm %s" % m.group(1)
    return p["algorithm"], None


# ---------------------------------------------------------------- reading the signature header

def parse_signature(p, headers):
    """Returns dict: header (name found or None), raw, signatures [text], timestamp, id."""
    out = {"header": None, "raw": None, "signatures": [], "timestamp": None, "id": None, "other_entries": []}
    fmt = p["format"]
    for name in p["signature_headers"]:
        values = headers.all(name)
        if not values:
            continue
        out["header"], out["raw"] = name, values[0]
        for value in values:
            if fmt["type"] == "prefix":
                if value.startswith(fmt["prefix"]):
                    out["signatures"].append(value[len(fmt["prefix"]):])
            elif fmt["type"] == "list":
                for item in filter(None, (x.strip() for x in value.split(fmt["separator"]))):
                    if item.startswith(fmt["prefix"]):
                        out["signatures"].append(item[len(fmt["prefix"]):])
                    else:
                        out["other_entries"].append(re.split(r"[=,]", item)[0][:12])
            else:
                for item in value.split(fmt["separator"]):
                    key, sep, val = item.strip().partition("=")
                    if key == fmt["signature_key"]:
                        out["signatures"].append(val)
                    elif key == fmt["timestamp_key"]:
                        out["timestamp"] = val
                    elif sep:
                        out["other_entries"].append(key[:12])
        break
    if p["timestamp_header"]:
        out["timestamp"] = headers.get(p["timestamp_header"])
    if p["id_header"]:
        out["id"] = headers.get(p["id_header"])
    return out


def decode_signature(text, encoding):
    """Strict decoding in the provider's documented encoding."""
    try:
        if encoding == "hex":
            return bytes.fromhex(text) if re.match(r"^([0-9a-f]{2})+$", text) else None
        return base64.b64decode(text, validate=True) if text else None
    except (binascii.Error, ValueError):
        return None


def parse_time(text, unit="s"):
    """Epoch seconds as float, or None. Epoch in s or ms, or ISO 8601 with an offset."""
    text = (text or "").strip()
    if re.match(r"^\d{1,17}$", text):
        return int(text) / (1000.0 if unit == "ms" else 1.0)
    try:
        t = datetime.datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", re.sub(r"\.\d+", "", text)))
    except ValueError:
        return None
    return t.timestamp() if t.tzinfo else None


def body_time(p, body):
    if not p["body_timestamp"]:
        return None
    m = re.search(rb'"' + p["body_timestamp"].encode() + rb'"\s*:\s*(\d{1,17})', body)
    return m.group(1).decode() if m else None


def judge_time(p, sig, body, received_at):
    """Timestamp status: not_signed, missing, unreadable, not_judged, fresh, stale or future."""
    signed_in_header = "{timestamp}" in p["signed"]
    if not signed_in_header and not p["body_timestamp"]:
        return {"status": "not_signed"}
    raw = sig["timestamp"] if signed_in_header else body_time(p, body)
    if not raw:
        return {"status": "missing"}
    value = parse_time(raw, p["timestamp_unit"])
    out = {"status": "unreadable", "value": raw[:40]}
    out["tolerance_seconds"] = p["tolerance_seconds"] or DEFAULT_TOLERANCE
    out["tolerance_source"] = p["tolerance_source"] or "this tool's default; the provider's page gives no value"
    if value is None:
        return out
    if received_at is None:
        out["status"] = "not_judged"
        return out
    out["age_seconds"] = round(received_at - value, 3)
    out["status"] = "stale" if out["age_seconds"] > out["tolerance_seconds"] else \
        "future" if out["age_seconds"] < -out["tolerance_seconds"] else "fresh"
    return out


# ---------------------------------------------------------------- verify and sign

def form_part(p, req, url):
    if "{form}" not in p["signed"] or not is_form(req) or "bodySHA256=" in (url or ""):
        return b""
    return twilio_form(form_pairs(req.body))


def content_variants(p, req, sig, url=None, body=None):
    """The exact signed content. Twilio signs with or without the port, so its own SDK tries both."""
    url = url or req.url
    urls = [url]
    if p["id"] == "twilio" and url:
        default = 443 if url.lower().startswith("https") else 80
        urls = [url_with_port(url, None), url_with_port(url, url_port(url) or default)]
    out = []
    for u in urls:
        data = signed_bytes(p["signed"], req.body if body is None else body, sig["timestamp"], sig["id"], u,
                            req.method, form_part(p, req, u))
        if data is not None:
            out.append(data)
    return out


def body_hash_ok(p, req, url=None):
    """Twilio JSON bodies: True, False, or None when there is no bodySHA256 parameter."""
    if p["id"] != "twilio" or not (url or req.url):
        return None
    given = urllib.parse.parse_qs(urllib.parse.urlsplit(url or req.url).query).get("bodySHA256")
    if not given:
        return None
    return hmac.compare_digest(hashlib.sha256(req.body).hexdigest(), given[0].lower())


def verify(p, req, secrets, received_at=None):
    """Checks a request exactly as documented. No guessing: see whs_diagnose for that."""
    sig = parse_signature(p, req.headers)
    out = {"provider": p["id"], "doc": p["doc"], "signature_header": sig["header"], "matched_secret": None,
           "timestamp": judge_time(p, sig, req.body, received_at), "problems": []}
    if "url" in p["needs"] and not req.url:
        raise InputError("%s signs the URL: pass the public one the provider calls, with --url" % p["name"])
    algo, bad = algorithm_for(p, req.headers)
    digests = [d for d in (decode_signature(s, p["encoding"]) for s in sig["signatures"]) if d]
    if not sig["header"]:
        out["signature"] = "missing"
        return out
    if bad:
        out["signature"] = "unsupported"
        out["problems"].append(bad)
        return out
    if not sig["signatures"]:
        only_asym = p["secret"] == "base64" and set(sig["other_entries"]) & {"v1a", "v2a"}
        out["signature"] = "unsupported" if only_asym else "malformed"
        out["problems"].append("only ed25519 signatures are present, which this tool does not check" if only_asym
                               else "no signature in the documented format")
        return out
    if not digests:
        out["signature"] = "malformed"
        out["problems"].append("the signature is not valid %s" % p["encoding"])
        return out
    contents = content_variants(p, req, sig)
    if not contents:
        out["signature"] = "mismatch"
        out["problems"].append("a signed value is missing: " + ", ".join(
            f for f, v in (("timestamp", sig["timestamp"]), ("id", sig["id"])) if "{%s}" % f in p["signed"] and not v))
        return out
    out["signature"] = "mismatch"
    for s in secrets:
        key = derive_key(p, s.value)
        if key is None:
            out["problems"].append("%s is not valid %s, which %s secrets are" % (s.label, p["secret"], p["name"]))
            continue
        if any(hmac.compare_digest(hmac.new(key, c, algo).digest(), d) for c in contents for d in digests):
            out["signature"], out["matched_secret"] = "match", s.label
            break
    if out["signature"] == "match" and body_hash_ok(p, req) is False:
        out["signature"] = "mismatch"
        out["problems"].append("the URL signature is right but bodySHA256 does not match the body, so the body was changed")
    elif out["signature"] == "match" and p["id"] == "twilio" and req.body and not is_form(req) and body_hash_ok(p, req) is None:
        out["problems"].append("the body is not form data and there is no bodySHA256 parameter: the signature covers only the URL")
    return out


def now_text(unit, now=None):
    now = time.time() if now is None else now
    if unit == "ms":
        return str(int(now * 1000))
    if unit == "iso":
        return datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(int(now))


def sign(p, key, body, content_type="application/json", timestamp=None, id=None, url=None, method="POST"):
    """Builds the headers the provider would send. Returns (headers list, url as signed)."""
    if "url" in p["needs"] and not url:
        raise InputError("%s signs the URL: pass --url" % p["name"])
    headers = [("Content-Type", content_type)]
    req = Request(body, Headers(headers), method, url)
    if p["id"] == "twilio" and not is_form(req) and body and "bodySHA256=" not in url:
        url += ("&" if "?" in url else "?") + "bodySHA256=" + hashlib.sha256(body).hexdigest()
    timestamp = timestamp or now_text(p["timestamp_unit"])
    id = id or "msg_whsig_test"
    data = signed_bytes(p["signed"], body, timestamp, id, url, method, form_part(p, req, url))
    digest = hmac.new(key, data, p["algorithm"]).digest()
    text = digest.hex() if p["encoding"] == "hex" else base64.b64encode(digest).decode()
    fmt = p["format"]
    if fmt["type"] == "pairs":
        value = "%s=%s%s%s=%s" % (fmt["timestamp_key"], timestamp, fmt["separator"], fmt["signature_key"], text)
    else:
        value = fmt["prefix"] + text
    if p["timestamp_header"]:
        headers.append((p["timestamp_header"], timestamp))
    if p["id_header"]:
        headers.append((p["id_header"], id))
    dedupe = (p["dedupe"] or {}).get("header")
    if dedupe and dedupe != p["id_header"]:
        headers.append((dedupe, id))
    headers.append((p["signature_headers"][0], value))
    return headers, url
