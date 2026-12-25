"""Finds which known mistake turns a mismatching signature into a matching one.

Three things feed a signature: the body bytes, the secret, and the recipe (template, algorithm). For each there is a
fixed list of variants, every one a mistake seen in practice. All single variants are tried, then all pairs. Only the
secrets the user supplied are used. A digest either matches in full or not at all, so a match is not a guess.
"""
import base64
import binascii
import decimal
import hashlib
import hmac
import json
import re
import urllib.parse
import zlib

import whs_core as core

MAX_HASHES = 150000
MAX_HASHED_BYTES = 1 << 30
JSON_LIMIT = 1024 * 1024
JSON_FULL_LIMIT = 128 * 1024

# code: (why it happens, what to do)
CAUSES = {
    "BODY_RESERIALISED": (
        "Something parsed the JSON and wrote it out again. The data is equal but the bytes are not.",
        "Verify against the raw request bytes, before any JSON middleware. See references/raw-body.md for the framework."),
    "BODY_TRAILING_NEWLINE": (
        "A line ending at the end of the body was added or removed, often by an editor, `echo`, a here-doc or a log line.",
        "Keep the body as bytes end to end. If you saved it by hand, capture it again with `whsig.py capture`."),
    "BODY_LINE_ENDINGS": (
        "CRLF and LF were converted, typically by a text-mode file read or write, or git autocrlf on a fixture.",
        "Read and write the body in binary mode, and mark fixtures as `-text` in .gitattributes."),
    "BODY_BOM": ("A UTF-8 byte order mark was added or removed.", "Save fixtures as UTF-8 without BOM, and do not decode with utf-8-sig."),
    "BODY_CHARSET": (
        "The body was decoded with one character set and encoded with another.",
        "Do not turn the body into a string before hashing. If you must, use UTF-8 in both directions."),
    "BODY_COMPRESSED": (
        "One side hashed the compressed bytes and the other the decompressed ones.",
        "Hash the bytes in the form the provider signed, and check which layer (proxy, framework) decompresses."),
    "BODY_WRAPPED": (
        "The body reached the code inside an extra encoding: base64, a JSON string literal, percent-encoding or chunk framing.",
        "Undo that layer first. On AWS API Gateway and Lambda, base64-decode the body when isBase64Encoded is true."),
    "FORM_REENCODED": (
        "The form fields were parsed and encoded again, or changed by the framework (trimmed, blanks dropped).",
        "Hash the raw form body. For Twilio, pass every field unchanged, including empty ones."),
    "BODY_EMPTY": (
        "An empty body was hashed: the stream had already been read, or the body was never captured.",
        "Read the body once, keep the bytes, and pass those to both the verifier and the parser."),
    "SECRET_WHITESPACE": (
        "The secret has whitespace, a line ending or a BOM around it.",
        "Trim the value where it is stored. Secret managers and `echo` without -n commonly add a newline."),
    "SECRET_QUOTES": (
        "Quote marks are, or are not, part of the secret on one side.", "Remove the quotes where the secret is stored: docker --env-file and some dashboards keep them as part of the value."),
    "SECRET_ASSIGNMENT": ("The secret value contains its own variable name (NAME=value).", "Store only the part after the equals sign."),
    "SECRET_OTHER": (
        "A different secret from the first one you listed is the right one.",
        "Point the app at that secret. Common mix-ups: test and live, CLI and dashboard endpoint, old and rotated, two endpoints."),
    "SECRET_ENCODING": (
        "The key bytes were derived from the secret in the wrong way (prefix kept or removed, base64 or hex decoded or not).",
        "Follow the provider's rule: see `whsig.py providers --show ID`."),
    "TIMESTAMP_OMITTED": ("Only the body was hashed, without the values that go with it.", "Build the signed content exactly as the provider documents it."),
    "TEMPLATE_WRONG": ("The parts were joined in another order or with other separators.", "Build the signed content exactly as the provider documents it."),
    "TIMESTAMP_CHANGED": (
        "The timestamp that was hashed is not the text in the header (converted between seconds and milliseconds, or reformatted).",
        "Use the header's timestamp text unchanged."),
    "ALGORITHM_WRONG": ("A different hash algorithm was used.", "Use the algorithm the provider documents for this header."),
    "NOT_HMAC": ("A plain hash was used, or key and message were swapped.", "Use HMAC with the secret as key and the signed content as message."),
    "URL_MISMATCH": (
        "The URL that was hashed is not the one supplied. Proxies and tunnels change scheme, host, port or path.",
        "Use the public URL as registered with the provider. Behind a proxy, configure trusted forwarded headers or set the URL explicitly."),
    "ENCODING_WRONG": ("The digest is right but written in another encoding (hex, base64, upper case).", "Encode it as the header does, or compare decoded bytes."),
    "SIGNATURE_PREFIX": (
        "The digest is right but the documented prefix in front of it is missing or different.",
        "Send the header exactly as documented. If a proxy or a test script builds it, add the prefix there."),
    "BODY_HASH_MISMATCH": (
        "The URL signature is right, but the body does not match the bodySHA256 value in that URL: the body was changed after signing.",
        "Pass the raw body bytes to the validator. If the capture was saved by hand, capture it again."),
    "WRONG_HEADER": ("The signature was read from, or sent in, a different header.", "Read the header named in the provider's documentation."),
}


class Variant:
    __slots__ = ("codes", "text", "value")

    def __init__(self, codes, text, value):
        self.codes, self.text, self.value = codes, text, value


# ---------------------------------------------------------------- body variants

class Num(str):
    """A JSON number kept as its original text."""


class Pairs(list):
    """A JSON object kept as ordered pairs, so duplicate keys and order survive."""


def _js_number(text):
    """ECMAScript Number::toString. repr() already gives the shortest digits; only the layout differs."""
    f = float(text)
    if f != f:
        raise ValueError  # NaN is not JSON, and a JavaScript parser refuses it
    if f in (float("inf"), float("-inf")):
        return "null"  # what JSON.stringify writes for Infinity
    if f == 0:
        return "0"
    sign, digits, exponent = decimal.Decimal(repr(f)).normalize().as_tuple()
    digits, count = "".join(map(str, digits)), len(digits)
    point = count + exponent  # position of the decimal point relative to the digits
    if count <= point <= 21:
        out = digits + "0" * (point - count)
    elif 0 < point <= 21:
        out = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        out = "0." + "0" * -point + digits
    else:
        out = digits[0] + ("." + digits[1:] if count > 1 else "") + "e%+d" % (point - 1)
    return "-" * sign + out


def _number(text, mode):
    try:
        if mode == "js":
            return Num(_js_number(text))
        if mode == "python" and re.search(r"[.eE]", text):
            f = float(text)
            return Num(repr(f) if abs(f) != float("inf") else "Infinity" if f > 0 else "-Infinity")
    except (ValueError, ArithmeticError):
        pass
    return text


def round_trip(node, mode):
    """What is left after a parser with ordinary objects: the last duplicate key wins, numbers become floats, and
    JavaScript moves integer-like keys to the front in ascending order."""
    if isinstance(node, Num):
        return _number(node, mode)
    if isinstance(node, Pairs):
        kept = {}
        for k, v in node:
            kept[k] = v
        items = [(k, round_trip(v, mode)) for k, v in kept.items()]
        if mode == "js":
            index = lambda k: re.match(r"^(0|[1-9][0-9]{0,9})$", k) and int(k) < 2 ** 32 - 1
            items = sorted((x for x in items if index(x[0])), key=lambda x: int(x[0])) + [x for x in items if not index(x[0])]
        return Pairs(items)
    if isinstance(node, list):
        return [round_trip(x, mode) for x in node]
    return node


def write_json(node, layout, ascii_mode, slash, html, sort):
    """A serialiser with the switches in which real ones differ."""
    colon, comma, indent = {"compact": (":", ",", None), "spaced": (": ", ", ", None), "indent2": (": ", ",", "  "),
                            "indent4": (": ", ",", "    "), "tab": (": ", ",", "\t"), "ruby": (": ", ",", "  ")}[layout]

    def text(s):
        out = json.dumps(s, ensure_ascii=ascii_mode != "raw")
        if ascii_mode == "upper":
            out = re.sub(r"(?<!\\)((?:\\\\)*)\\u([0-9a-f]{4})", lambda m: m.group(1) + "\\u" + m.group(2).upper(), out)
        if slash:
            out = out.replace("/", "\\/")
        if html:
            for ch in "<>&\u2028\u2029":
                out = out.replace(ch, "\\u%04x" % ord(ch))
        return out

    def walk(n, pad):
        if isinstance(n, Num):
            return str(n)
        if isinstance(n, str):
            return text(n)
        if n is None or n is True or n is False:
            return {None: "null", True: "true", False: "false"}[n]
        is_obj = isinstance(n, Pairs)
        left, right = "{}" if is_obj else "[]"
        if not n:
            return "[\n\n%s]" % pad if layout == "ruby" and not is_obj else left + right
        inner = pad + (indent or "")
        items = sorted(n, key=lambda kv: kv[0]) if is_obj and sort else n
        parts = [text(kv[0]) + colon + walk(kv[1], inner) for kv in items] if is_obj else [walk(x, inner) for x in items]
        if indent is None:
            return left + comma.join(parts) + right
        return left + "\n" + (",\n").join(inner + x for x in parts) + "\n" + pad + right

    return walk(node, "")


LAYOUTS = (("compact", "compact, as JSON.stringify writes it"), ("spaced", "with a space after colons and commas, as Python's json.dumps writes it"),
           ("indent2", "pretty-printed with 2 spaces"), ("indent4", "pretty-printed with 4 spaces"),
           ("tab", "pretty-printed with tabs"), ("ruby", "pretty-printed in the older Ruby style"))


def parse_json(body):
    try:
        return json.loads(body.decode("utf-8-sig"), object_pairs_hook=Pairs, parse_int=Num, parse_float=Num, parse_constant=Num)
    except (ValueError, RecursionError):
        return None


def json_variants(body):
    """Yields (text, bytes) for each way a serialiser might have written the same data."""
    if len(body) > JSON_LIMIT:
        return
    tree = parse_json(body)
    if not isinstance(tree, list):  # Pairs is a list too; bare values are not worth rewriting
        return
    try:
        flat = write_json(tree, "compact", "raw", False, False, False)
        full = len(body) <= JSON_FULL_LIMIT
        asciis = ["raw"] + ([] if flat.isascii() else ["lower", "upper"])
        slashes = [False, True] if "/" in flat else [False]
        htmls = [False, True] if full and re.search("[<>&\u2028\u2029]", flat) else [False]
        trees = {None: tree}
        for mode in ("js", "python"):
            again = round_trip(tree, mode)
            if write_json(again, "compact", "raw", False, False, False) != flat:
                trees[mode] = again
        sorts = [False, True] if full and write_json(tree, "compact", "raw", False, False, True) != flat else [False]
        for sort in sorts:
            for mode, source in trees.items():
                for html in htmls:
                    for slash in slashes:
                        for asc in asciis:
                            for layout, words in LAYOUTS:
                                extra = [w for w, on in (("keys sorted", sort), ("after parsing into ordinary %s values, which changes numbers, repeated keys or key order" % {"js": "JavaScript", "python": "Python"}.get(mode), mode),
                                         ("<, > and & escaped", html), ("slashes escaped", slash),
                                         ("non-ASCII escaped as \\uXXXX", asc == "lower"), ("non-ASCII escaped as \\uXXXX in upper case", asc == "upper")) if on]
                                data = write_json(source, layout, asc, slash, html, sort).encode("utf-8", "surrogatepass")
                                yield "the same JSON written %s%s" % (words, ("; " + ", ".join(extra)) if extra else ""), data
    except (RecursionError, UnicodeEncodeError):
        return


def inflate(body):
    for bits in (31, 15, -15):  # gzip, zlib, raw deflate
        try:
            d = zlib.decompressobj(bits)
            out = d.decompress(body, core.MAX_BODY)
            if d.eof and not d.unconsumed_tail:
                return out
        except zlib.error:
            pass
    return None


def dechunk(body):
    out, pos = b"", 0
    while True:
        end = body.find(b"\r\n", pos)
        m = re.match(rb"^([0-9a-fA-F]{1,8})(;.*)?$", body[pos:end]) if end > 0 else None
        if not m:
            return None
        size = int(m.group(1), 16)
        if size == 0:
            return out
        if body[end + 2 + size:end + 4 + size] != b"\r\n":
            return None
        out += body[end + 2:end + 2 + size]
        pos = end + 4 + size


def body_variants(req):
    body, form = req.body, core.is_form(req)
    out, seen = [], {body}

    def add(code, text, data):
        if data is not None and data not in seen:
            seen.add(data)
            out.append(Variant([code], text, data))

    nl = "BODY_TRAILING_NEWLINE"
    add(nl, "the body without its final line ending", body[:-2] if body.endswith(b"\r\n") else body[:-1] if body.endswith(b"\n") else None)
    add(nl, "the body without surrounding whitespace", body.strip())
    add(nl, "the body with a final LF added", body + b"\n")
    add(nl, "the body with a final CRLF added", body + b"\r\n")
    lf = body.replace(b"\r\n", b"\n")
    add("BODY_LINE_ENDINGS", "the body with CRLF changed to LF", lf)
    add("BODY_LINE_ENDINGS", "the body with LF changed to CRLF", lf.replace(b"\n", b"\r\n"))
    add("BODY_BOM", "the body without its byte order mark", body[3:] if body.startswith(b"\xef\xbb\xbf") else None)
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = body.decode("utf-16", "replace")
        add("BODY_CHARSET", "the UTF-16 body as UTF-8", text.encode("utf-8", "replace"))
        add("BODY_CHARSET", "the UTF-16 body as UTF-8, without the final line ending", re.sub(r"\r?\n$", "", text).encode("utf-8", "replace"))
    add("BODY_EMPTY", "an empty body", b"")
    if not body.isascii():
        for src in ("latin-1", "cp1252"):
            for frm, to, words in (("utf-8", src, "double-encoded UTF-8 undone, or the body sent as %s" % src),
                                   (src, "utf-8", "the body decoded as %s and encoded as UTF-8" % src)):
                try:
                    add("BODY_CHARSET", words, body.decode(frm).encode(to))
                except UnicodeError:
                    pass
        for how, words in (("replace", "the body with invalid or non-ASCII bytes replaced"), ("ignore", "the body with non-ASCII bytes dropped")):
            add("BODY_CHARSET", words, body.decode("ascii", how).encode("utf-8"))
            add("BODY_CHARSET", words + " (as ?)", body.decode("utf-8", "replace").encode("ascii", how))
    add("BODY_COMPRESSED", "the decompressed body", inflate(body))
    add("BODY_WRAPPED", "the body with chunked framing removed", dechunk(body))
    add("BODY_WRAPPED", "the body base64-decoded", core.b64(body) if len(body) > 8 else None)
    add("BODY_WRAPPED", "the body base64-encoded", base64.b64encode(body))
    if body[:1] == b'"':
        try:
            inner = json.loads(body.decode("utf-8"))
            add("BODY_WRAPPED", "the text inside the JSON string literal", inner.encode("utf-8", "surrogatepass") if isinstance(inner, str) else None)
        except (ValueError, UnicodeError):
            pass
    if len(body) <= JSON_LIMIT:
        try:
            add("BODY_WRAPPED", "the body as a JSON string literal (stringified twice)", json.dumps(body.decode("utf-8"), ensure_ascii=False).encode())
        except UnicodeError:
            pass
    add("BODY_WRAPPED", "the percent-decoded body", urllib.parse.unquote_to_bytes(body.replace(b"+", b" ")) if form else None)
    add("BODY_WRAPPED", "the percent-decoded body, plus signs kept", urllib.parse.unquote_to_bytes(body) if b"%" in body else None)
    if form and len(body) <= JSON_LIMIT:
        pairs = core.form_pairs(body)
        full = [p for p in pairs if p[1]]
        for words, items in (("parsed and encoded again", pairs), ("parsed and encoded again without empty fields", full),
                             ("with its fields sorted", sorted(pairs))):
            for quote in (urllib.parse.quote_plus, urllib.parse.quote):
                add("FORM_REENCODED", "the form body " + words, urllib.parse.urlencode(items, quote_via=quote, errors="surrogateescape").encode())
        add("FORM_REENCODED", "the form fields as a JSON object, as JSON.stringify(req.body) gives", json.dumps(dict(pairs), separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace"))
    variants = list(json_variants(body))
    for words, data in variants:
        add("BODY_RESERIALISED", words, data)
    for words, data in variants:
        add("BODY_RESERIALISED", words + ", with a final newline", data + b"\n")
    if not body.startswith(b"\xef\xbb\xbf"):
        add("BODY_BOM", "the body with a byte order mark in front", b"\xef\xbb\xbf" + body)
    return out


# ---------------------------------------------------------------- secret variants

def secret_variants(p, secrets):
    """[(Variant with key bytes, label)]. A fixed handful of readings per supplied secret; nothing is searched."""
    out, seen = [], set()
    for index, s in enumerate(secrets):
        other = ["SECRET_OTHER"] if index else []
        cleaned = [([], "", s.value)]
        for code, words, value in (
                ("SECRET_WHITESPACE", "with surrounding whitespace removed", s.value.strip()),
                ("SECRET_WHITESPACE", "with a literal \\n removed from the end", re.sub(rb"(\\r)?\\n$", b"", s.value)),
                ("SECRET_WHITESPACE", "with a BOM removed", s.value.replace(b"\xef\xbb\xbf", b"")),
                ("SECRET_QUOTES", "with quote marks removed", s.value.strip().strip(b"'\"")),
                ("SECRET_QUOTES", "with double quote marks around it", b'"' + s.value + b'"'), ("SECRET_QUOTES", "with single quote marks around it", b"'" + s.value + b"'"),
                ("SECRET_WHITESPACE", "with a space after it", s.value + b" "),
                ("SECRET_ASSIGNMENT", "without the NAME= in front", re.sub(rb"^\s*[A-Za-z_]\w*=(?=.)", b"", s.value).strip().strip(b"'\"")),
                ("SECRET_WHITESPACE", "with a final LF", s.value + b"\n"), ("SECRET_WHITESPACE", "with a final CRLF", s.value + b"\r\n")):
            if value and all(value != v for _, _, v in cleaned):
                cleaned.append(([code], words, value))
        for codes, words, value in cleaned:
            body = value[6:] if value.startswith(b"whsec_") else value
            try:
                unhex = binascii.unhexlify(body.strip())
            except (binascii.Error, ValueError):
                unhex = None
            readings = [([], "", core.derive_key(p, value)), (["SECRET_ENCODING"], "used as plain text, unchanged", value),
                        (["SECRET_ENCODING"], "used as plain text without the whsec_ prefix", body),
                        (["SECRET_ENCODING"], "base64-decoded after removing any whsec_ prefix", core.b64(body)),
                        (["SECRET_ENCODING"], "hex-decoded", unhex)]
            for more, how, key in readings:
                if not key or key in seen:
                    continue
                seen.add(key)
                notes = [t for t in (words, how) if t]
                if other or codes or more:
                    text = "the secret from %s%s" % (s.label, (" " + ", ".join(notes)) if notes else "")
                else:
                    text = ""
                out.append((Variant(other + codes + more, text, key), s.label))
    return out


# ---------------------------------------------------------------- recipe variants (template, URL, algorithm)

def url_variants(req, extra=()):
    """[(url, description)] from the supplied URLs and the request's own forwarding headers."""
    h = req.headers
    first = lambda name: (h.get(name) or "").split(",")[0].strip()
    fwd = dict(re.findall(r'(?i)\b(host|proto)="?([^";,\s]+)', h.get("Forwarded") or ""))
    fwd = {k.lower(): v for k, v in fwd.items()}
    bases = [u for u in [req.url] + list(extra) if u]
    out, seen = [], set()

    def add(url, words):
        if url not in seen and len(out) < 400:
            seen.add(url)
            out.append((url, words))

    for base in bases:
        u = urllib.parse.urlsplit(base)
        add(base, "another URL you listed" if base != req.url else "")
        hosts = [u.netloc] + [x for x in (first("X-Forwarded-Host"), fwd.get("host"), h.get("Host"), first("X-Original-Host")) if x]
        schemes = [u.scheme] + [s for s in (first("X-Forwarded-Proto"), fwd.get("proto"), "https", "http") if s in ("http", "https")]
        prefix = first("X-Forwarded-Prefix").rstrip("/")
        paths = [u.path, u.path.rstrip("/") if u.path.endswith("/") else u.path + "/"] + ([prefix + u.path] if prefix.startswith("/") else [])
        queries = [u.query, ""] + ([urllib.parse.unquote(u.query), urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(u.query, True)))] if u.query else [])
        for host in dict.fromkeys(hosts):
            for scheme in dict.fromkeys(schemes):
                port = re.sub(r"\D", "", first("X-Forwarded-Port"))
                for net in dict.fromkeys([host, re.sub(r":\d+$", "", host), re.sub(r":\d+$", "", host) + ":" + ("443" if scheme == "https" else "80")]
                                         + ([re.sub(r":\d+$", "", host) + ":" + port] if port else [])):
                    for path in dict.fromkeys(paths):
                        for query in dict.fromkeys(queries):
                            add(urllib.parse.urlunsplit((scheme, net, path, query, "")), "a different URL")
    return out


TEMPLATES = ["{body}", "{timestamp}.{body}", "{timestamp}:{body}", "{timestamp}{body}", "{body}{timestamp}", "v0:{timestamp}:{body}",
             "{id}.{timestamp}.{body}", "{timestamp}.{id}.{body}", "{id}{timestamp}{body}", "{url}{body}", "{body}{url}", "{url}{form}", "{form}"]


def recipe_variants(p, req, sig, extra_urls=()):
    """[Variant whose value is (kind, function body -> bytes or None)]; the first is the documented recipe."""
    ts, ident = sig["timestamp"], sig["id"]
    out = []

    def fill(template, body, t=ts, i=ident, url=req.url, form=None):
        part = core.form_part(p, req, url) if form is None else form
        return core.signed_bytes(template, body, t, i, url, req.method, part)

    out.append(Variant([], "", ("hmac", lambda b: fill(p["signed"], b))))
    if p["id"] == "twilio" and req.url:
        default = 443 if req.url.lower().startswith("https") else 80
        for u in (core.url_with_port(req.url, None), core.url_with_port(req.url, core.url_port(req.url) or default)):
            out.append(Variant([], "", ("hmac", lambda b, u=u: fill(p["signed"], b, url=u))))
    if p["needs"]:
        for url, words in url_variants(req, extra_urls):
            if words:
                out.append(Variant(["URL_MISMATCH"], "%s, %s" % (words, re.sub(r"//[^/@]*@", "//***@", url)), ("hmac", lambda b, u=url: fill(p["signed"], b, url=u))))
        if "{hubspot_url}" in p["signed"] and req.url:
            raw = p["signed"].replace("{hubspot_url}", "{url}")
            out.append(Variant(["URL_MISMATCH"], "the URL without HubSpot's percent-decoding step", ("hmac", lambda b: fill(raw, b))))
    if "{form}" in p["signed"] and core.is_form(req):
        pairs = core.form_pairs(req.body)
        for words, items in (("without the empty form fields", [(k, v) for k, v in pairs if v]),
                             ("with form values trimmed", [(k.strip(), v.strip()) for k, v in pairs]),
                             ("with only the last value of repeated fields", list(dict(pairs).items()))):
            data = core.twilio_form(items)
            out.append(Variant(["FORM_REENCODED"], "the content " + words, ("hmac", lambda b, d=data: fill(p["signed"], b, form=d))))
        out.append(Variant(["FORM_REENCODED"], "the form fields in the order received, not sorted",
                           ("hmac", lambda b: fill(p["signed"], b, form="".join(k + v for k, v in pairs).encode("utf-8", "surrogateescape")))))
    if ts and "{timestamp}" in p["signed"]:
        secs = core.parse_time(ts, p["timestamp_unit"])
        if secs is not None:
            for t in dict.fromkeys([str(int(secs)), str(int(secs * 1000)), str(secs)]):
                if t != ts:
                    out.append(Variant(["TIMESTAMP_CHANGED"], "the timestamp written as %s" % t, ("hmac", lambda b, t=t: fill(p["signed"], b, t=t))))
    for t in TEMPLATES:
        if t == p["signed"] or ("{form}" in t and "{form}" not in p["signed"]):
            continue
        plain = t == "{body}"
        code = "TIMESTAMP_OMITTED" if plain and "{timestamp}" in p["signed"] else "TEMPLATE_WRONG"
        out.append(Variant([code], "only the body" if plain else "content built as %s" % t, ("hmac", lambda b, t=t: fill(t, b))))
    for kind, words in (("swapped", "HMAC with key and message swapped"), ("plain", "a plain hash with no secret"),
                        ("prefix", "a plain hash of secret + content"), ("suffix", "a plain hash of content + secret")):
        out.append(Variant(["NOT_HMAC"], words, (kind, lambda b: fill(p["signed"], b))))
        if p["signed"] != "{body}":
            out.append(Variant(["NOT_HMAC", "TIMESTAMP_OMITTED"], words + ", over the body alone", (kind, lambda b: b)))
    return out


SIZES = {16: "md5", 20: "sha1", 32: "sha256", 48: "sha384", 64: "sha512"}


def digest(kind, algo, key, data):
    if kind == "hmac":
        return hmac.new(key, data, algo).digest()
    if kind == "swapped":
        return hmac.new(data, key, algo).digest()
    return hashlib.new(algo, {"plain": data, "prefix": key + data, "suffix": data + key}[kind]).digest()


# ---------------------------------------------------------------- targets

def loose_decode(text):
    """[(digest, encoding words)] for a signature written in any usual way, with or without a prefix."""
    out = []
    text = text.strip().strip("'\"")
    for t in dict.fromkeys([text, re.sub(r"^(sha\d+|v\d\w?|h1|t)[=,]", "", text)]):
        if re.match(r"^([0-9a-fA-F]{2})+$", t):
            out.append((bytes.fromhex(t), "hex" if t == t.lower() else "upper-case hex"))
        raw = core.b64(t.encode("utf-8", "replace"))
        if raw:
            std = "base64" if not re.search("[-_]", t) and len(t) % 4 == 0 else "URL-safe or unpadded base64"
            out.append((raw, std))
            if re.match(rb"^([0-9a-f]{2})+$", raw):
                out.append((bytes.fromhex(raw.decode()), "base64 of the hex text"))
    return [(d, e) for d, e in out if len(d) in SIZES]


def signature_like(headers, skip):
    return [(k, v) for k, v in headers.pairs if re.search(r"(?i)sign|hmac|digest", k) and k.lower() not in skip
            and "agent" not in k.lower() and "input" not in k.lower() and len(v) < 2000]


def header_targets(p, req, sig):
    """[(digest, encoding, header name, is documented header)]"""
    out = []
    for text in sig["signatures"]:
        out += [(d, e, sig["header"], True) for d, e in loose_decode(text)]
    if sig["header"] and not sig["signatures"]:
        for item in re.split(r"[;\s,]+", sig["raw"]):
            out += [(d, e, sig["header"], True) for d, e in loose_decode(item)]
    if not sig["header"]:
        for name, value in signature_like(req.headers, ()):
            for item in re.split(r"[;\s,]+", value):
                out += [(d, e, name, False) for d, e in loose_decode(item)]
    return out[:20]


# ---------------------------------------------------------------- the search

class Search:
    def __init__(self, targets, expected_algo):
        self.targets = targets
        self.algos = list(dict.fromkeys([expected_algo] + [SIZES[len(t[0])] for t in targets]))
        self.algos = [a for a in self.algos if any(SIZES[len(t[0])] == a for t in targets)]
        self.expected = expected_algo
        self.wanted = {}
        for t in targets:
            self.wanted.setdefault(t[0], t)
        self.tried = self.hashed = 0
        self.cut = False

    def test(self, body, secret, recipe):
        """Returns [(target, algorithm)] that match."""
        kind, build = recipe.value
        data = build(body.value)
        if data is None or self.cut:
            return []
        hits = []
        for algo in self.algos:
            self.tried += 1
            self.hashed += len(data)
            if self.tried > MAX_HASHES or self.hashed > MAX_HASHED_BYTES:
                self.cut = True
                return hits
            t = self.wanted.get(digest(kind, algo, secret.value, data))
            if t:
                hits.append((t, algo))
        return hits


def run_search(p, req, sig, secrets, targets, expected_algo, extra_urls=()):
    """Returns (matches at the simplest level that has any, Search, counts)."""
    bodies = [Variant([], "", req.body)] + body_variants(req)
    keys = secret_variants(p, secrets)
    recipes = recipe_variants(p, req, sig, extra_urls)
    search = Search(targets, expected_algo)
    exact_recipes = [r for r in recipes if not r.codes]
    exact_keys = [k for k in keys if not k[0].codes]
    counts = {"body": len(bodies) - 1, "secret": sum(1 for k in keys if k[0].codes), "recipe": len(recipes) - len(exact_recipes)}
    other_b, other_k, other_r = bodies[1:], [k for k in keys if k[0].codes], [r for r in recipes if r.codes]
    levels = [[(bodies[:1], exact_keys, exact_recipes)],
              [(other_b, exact_keys, exact_recipes), (bodies[:1], other_k, exact_recipes), (bodies[:1], exact_keys, other_r)],
              [(other_b, other_k, exact_recipes), (bodies[:1], other_k, other_r), (other_b, exact_keys, other_r)]]
    for level in levels:
        found, seen = [], set()
        for bs, ks, rs in level:
            for b in bs:
                for k, label in ks:
                    for r in rs:
                        for target, algo in search.test(b, k, r):
                            codes = b.codes + k.codes + r.codes
                            if algo != expected_algo:
                                codes = codes + ["ALGORITHM_WRONG"]
                            if tuple(codes) not in seen:
                                seen.add(tuple(codes))
                                found.append({"codes": codes, "body": b, "secret": label, "secret_text": k.text, "recipe_text": r.text,
                                              "algorithm": algo, "encoding": target[1], "header": target[2], "documented_header": target[3]})
        if found:
            found.sort(key=lambda m: len(m["codes"]))
            return found[:3], search, counts
    return [], search, counts


# ---------------------------------------------------------------- evidence that needs no secret

def first_difference(a, b):
    n = min(len(a), len(b))
    if a[:n] == b[:n]:
        return n
    lo, hi = 0, n
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if a[:mid] == b[:mid] else (lo, mid)
    return lo


def evidence(p, req, sig, secrets):
    """Facts about the capture. `body` is intact, changed or unknown. Returns (list, body verdict, secret hint)."""
    facts, body_state, secret_hint = [], "unknown", None
    h, body = req.headers, req.body

    def fact(code, text):
        facts.append({"code": code, "text": text})

    if p["id"] == "stripe" and sig["raw"]:
        extra = dict(x.strip().partition("=")[::2] for x in sig["raw"].split(","))
        want = extra.get("payload", "")
        if re.match(r"^[0-9a-f]{6,64}$", want):
            if hashlib.sha256(body).hexdigest().endswith(want):
                body_state = "intact"
                fact("STRIPE_BODY_INTACT", "Stripe's payload= hint matches the captured body, so the body is unchanged.")
            else:
                body_state = "changed"
                fact("STRIPE_BODY_CHANGED", "Stripe's payload= hint does not match the captured body, so the body was changed after Stripe sent it.")
        tail = re.search(r"\*([A-Za-z0-9]{3,8})$", extra.get("secret", ""))
        if tail:
            good = [s.label for s in secrets if s.value.strip().strip(b"'\"").endswith(tail.group(1).encode())]
            secret_hint = bool(good)
            fact("STRIPE_SECRET_HINT", "Stripe's secret= hint fits %s." % ", ".join(good) if good else
                 "Stripe's secret= hint (ending %s) fits none of the supplied secrets: the app holds another endpoint's secret." % tail.group(1))
        if extra.get("destination"):
            fact("STRIPE_DESTINATION", "The event was sent for endpoint %s. Use that endpoint's secret." % extra["destination"][:60])
    ok = core.body_hash_ok(p, req)
    if ok is not None:
        body_state = "intact" if ok else "changed"
        fact("TWILIO_BODY_HASH", "bodySHA256 in the URL %s the captured body." % ("matches" if ok else "does not match"))
    m = re.search(r"sha-256=:([A-Za-z0-9+/=]+):", h.get("Content-Digest") or "")
    if m:
        ok = core.b64(m.group(1).encode()) == hashlib.sha256(body).digest()
        body_state = "intact" if ok else "changed"
        fact("CONTENT_DIGEST", "Content-Digest %s the captured body." % ("matches" if ok else "does not match"))
    length = h.get("Content-Length") or ""
    if re.match(r"^[0-9]{1,15}$", length) and int(length) != len(body):
        if body_state == "unknown" and not h.get("Content-Encoding"):
            body_state = "changed"
        fact("LENGTH_DIFFERS", "Content-Length says %s bytes but the captured body has %d." % (length, len(body)))
    if h.get("Content-Encoding"):
        fact("CONTENT_ENCODING", "Content-Encoding is %s: check whether the provider signed the compressed or the plain bytes%s." % (
            h.get("Content-Encoding")[:20], " (brotli and zstd cannot be unpacked here)" if re.search("br|zstd", h.get("Content-Encoding")) else ""))
    if not body:
        fact("BODY_IS_EMPTY", "The captured body is empty.")
    if b"\xef\xbf\xbd" in body:
        fact("BODY_LOSSY", "The body contains U+FFFD replacement characters: bytes were lost in decoding and cannot be recovered.")
    tree = parse_json(body) if len(body) <= JSON_LIMIT else None
    if isinstance(tree, Pairs) and len(tree) > 3 and [k for k, _ in tree] == sorted(k for k, _ in tree):
        fact("KEYS_SORTED", "The JSON keys are in alphabetical order. If something sorted them, the original order is gone and cannot be reconstructed.")
    elif tree is None and body[:1] in (b"{", b"[") and len(body) <= JSON_LIMIT:
        fact("JSON_INVALID", "The body starts like JSON but does not parse: it may be truncated.")
    for note in h.notes:
        fact("HEADER_NAMES", note + ".")
    return facts, body_state, secret_hint


# ---------------------------------------------------------------- report

def describe(p, match, original, side):
    """Turns a match into findings with a location, a reason and a fix."""
    b = match["body"]
    what = [t for t in (b.text, match["secret_text"], match["recipe_text"]) if t]
    if "ALGORITHM_WRONG" in match["codes"]:
        what.append("the %s algorithm" % match["algorithm"].upper())
    out = []
    for code in match["codes"]:
        why, fix = CAUSES[code]
        out.append({"code": code, "severity": "high", "location": side, "why": why, "fix": fix})
    summary = "The %s is reproduced exactly by using: %s." % ("signature in the header" if side == "captured request" else "app's value", "; ".join(what) or "the documented recipe")
    result = {"summary": summary, "secret": match["secret"], "causes": out}
    if b.codes:
        result["difference"] = {"captured_bytes": len(original), "hashed_bytes": len(b.value), "first_different_byte": first_difference(original, b.value)}
    return result


def diagnose(p, req, secrets, received_at=None, app_signature=None, extra_urls=()):
    """Returns (result dict, reconstructed body or None)."""
    sig = core.parse_signature(p, req.headers)
    if "url" in p["needs"] and not req.url:
        raise core.InputError("%s signs the URL: pass the one your app uses, with --url" % p["name"])
    first = core.verify(p, req, secrets, received_at)
    for url in extra_urls:
        core.check_url(url, "--also-url")
    facts, body_state, secret_hint = evidence(p, req, sig, secrets)
    algo, _ = core.algorithm_for(p, req.headers)
    out = {"provider": p["id"], "doc": p["doc"], "documented_check": first, "facts": facts, "body_state": body_state, "findings": [], "matches": [],
           "verdict": None, "tried": {}, "not_ruled_out": []}
    rebuilt = None

    def add(code, severity, location, why, fix):
        out["findings"].append({"code": code, "severity": severity, "location": location, "why": why, "fix": fix})

    t = first["timestamp"]
    if t["status"] in ("stale", "future"):
        add("TIMESTAMP_SKEW", "high", "timestamp", "The signed timestamp is %s seconds %s the receive time; the limit is %s." % (
            abs(t["age_seconds"]), "before" if t["status"] == "stale" else "after", t["tolerance_seconds"]),
            "Check the server clock (NTP), seconds versus milliseconds, and any queue between receiving and verifying. Verify first, then queue.")
    elif t["status"] == "missing":
        add("TIMESTAMP_MISSING", "high", "headers", "The provider signs a timestamp but the request has none.", "Look for %s in the original request: the sender, a proxy or the capture may have dropped it." % (
            p["timestamp_header"] or p["body_timestamp"] or p["signature_headers"][0]))
    elif t["status"] == "unreadable":
        add("TIMESTAMP_UNREADABLE", "medium", "headers", "The timestamp is not in the documented form.", "Compare the header with the provider's page.")
    if "{id}" in p["signed"] and not sig["id"]:
        add("ID_MISSING", "high", "headers", "The provider signs %s but the request has none." % p["id_header"], "Look for it in the original request: the sender, a proxy or the capture may have dropped it.")
    if sig["raw"] and re.search(r"\*{3,}|\[redacted\]|\.\.\.", sig["raw"].split("secret=")[0], re.I):
        add("SIGNATURE_REDACTED", "high", "headers", "The signature value was masked or shortened by the capture.", "Capture the request again with `whsig.py capture`.")

    if first["signature"] == "match":
        facts[:] = [f for f in facts if f["code"] != "KEYS_SORTED"]  # only of interest when something is wrong
        clean = first["matched_secret"] == secrets[0].label
        if clean:
            out["verdict"] = "The captured request is valid with the first secret. The app itself must be using other inputs or another recipe."
        else:
            out["verdict"] = "The captured request is valid, but with %s rather than the first secret, %s." % (first["matched_secret"], secrets[0].label)
            why, fix = CAUSES["SECRET_OTHER"]
            add("SECRET_OTHER", "high", first["matched_secret"], why, fix)
        label = first["matched_secret"]
        used = next(s for s in secrets if s.label == label)
        if used.value != used.value.strip():
            add("SECRET_WHITESPACE", "low", label, "The secret has whitespace around it. This scheme's decoder ignores it here, but another library may not.", "Trim the stored value.")
    else:
        targets = header_targets(p, req, sig)
        if not sig["header"]:
            others = [k for k, _ in signature_like(req.headers, ())]
            add("SIGNATURE_HEADER_MISSING", "high", "headers", "%s is not in the request.%s" % (
                " / ".join(p["signature_headers"]), " Signature-like headers that are: %s." % ", ".join(others[:6]) if others else ""),
                "Check the provider, the endpoint's signing setup, and whether a proxy strips the header.")
        if targets:
            matches, search, counts = run_search(p, req, sig, secrets, targets, algo, extra_urls)
            out["tried"] = {"hashes": search.tried, "variants": counts, "complete": not search.cut}
            for m in matches:
                extra = []
                if m["documented_header"] and m["encoding"] != p["encoding"]:
                    extra.append("ENCODING_WRONG")
                if not m["documented_header"]:
                    extra.append("WRONG_HEADER")
                elif not sig["signatures"]:
                    extra.append("SIGNATURE_PREFIX")
                if core.body_hash_ok(p, req) is False:
                    extra.append("BODY_HASH_MISMATCH")
                m["codes"] = m["codes"] + extra
                out["matches"].append(describe(p, m, req.body, "captured request"))
            if matches:
                if matches[0]["body"].codes:
                    rebuilt = matches[0]["body"].value
                codes = matches[0]["codes"]
                out["verdict"] = "Cause found: %s." % " + ".join(codes) if codes else \
                    "The digest in the header is right for this body and secret, but the header is not as documented."
        if not out["matches"]:
            out["verdict"] = conclude(p, req, sig, first, body_state, secret_hint, bool(targets), out)

    if app_signature:
        out["app"] = diagnose_app(p, req, sig, secrets, app_signature, algo, extra_urls, first)
        if first["signature"] == "match" and out["app"]["verdict"]:
            out["verdict"] = out["app"]["verdict"]
    elif first["signature"] == "match":
        out["next"] = ("Log the signature your app computes for this request and run again with --app-signature-file, "
                       "or run `whsig.py audit` on the handler.")
    return out, rebuilt


def conclude(p, req, sig, first, body_state, secret_hint, had_target, out):
    if first["signature"] == "unsupported":
        return "Not checked: " + "; ".join(first["problems"]) + "."
    if not had_target:
        return "Nothing to compare with: there is no readable signature in the headers."
    out["not_ruled_out"] = ["a secret you did not supply", "edits to the body that change its data or lose its original key order, number format or whitespace",
                            "three or more mistakes at once"]
    if p["needs"]:
        out["not_ruled_out"].append("a public URL other than the ones tried (list more with --also-url)")
    if not out["tried"].get("complete", True):
        out["not_ruled_out"].append("part of the list: the work limit was reached because the body is large")
    absent = [name for field, name in (("timestamp", p["timestamp_header"] or "the timestamp"), ("id", p["id_header"]))
              if "{%s}" % field in p["signed"] and not sig[field]]
    if absent:
        out["not_ruled_out"].insert(0, "anything about the body or the secret: without %s the signed content cannot be rebuilt" % " and ".join(absent))
        return "Cannot be decided: %s is signed but missing from the request, so neither the body nor the secret could be tested. Capture the request with all its headers." % " and ".join(absent)
    if p["needs"]:
        url = "the provider signed a URL that was not tried, or the secret is not among those supplied. Check the registered URL first, and add it with --also-url."
        if body_state == "changed" and core.body_hash_ok(p, req) is None:
            return "No listed mistake explains it. The body differs from what was sent, which is enough to cause this: capture the raw bytes. The URL or the secret may be wrong as well."
        return "No listed mistake explains it. " + {
            "intact": "The body is unchanged, so either " + url, "changed": "The body was changed, and in addition " + url,
        }.get(body_state, "Three explanations are left: the body was changed, " + url)
    if body_state == "intact":
        return "No listed mistake explains it. The body is unchanged, so the secret is most likely the wrong one."
    if secret_hint is False:
        return "No listed mistake explains it. Stripe's hint says none of the supplied secrets is the right one."
    if body_state == "changed":
        return "No listed mistake explains it. The body differs from what was sent in a way that cannot be undone here: capture the raw bytes."
    signed = [h for h in (p["timestamp_header"], p["id_header"]) if h and ("{timestamp}" in p["signed"] or "{id}" in p["signed"])]
    return "No listed mistake explains it. Either the secret is not among those supplied, or the body%s was changed in another way." % (
        " or a signed header (%s)" % ", ".join(signed) if signed else "")


def diagnose_app(p, req, sig, secrets, text, algo, extra_urls, first):
    """Works out how the app arrived at the value it computed."""
    out = {"verdict": None, "matches": [], "tried": {}}
    targets = [(d, e, "app", True) for d, e in loose_decode(text)]
    if not targets:
        out["verdict"] = "The app's value is not a recognisable digest (hex or base64 of 16 to 64 bytes)."
        return out
    if first["signature"] == "match" and first["matched_secret"] != secrets[0].label:
        secrets = [s for s in secrets if s.label == first["matched_secret"]] + [s for s in secrets if s.label != first["matched_secret"]]
    matches, search, counts = run_search(p, req, sig, secrets, targets, algo, extra_urls)
    out["tried"] = {"hashes": search.tried, "variants": counts, "complete": not search.cut}
    for m in matches:
        if not m["codes"] and m["encoding"] != p["encoding"]:
            m["codes"] = ["ENCODING_WRONG"]
        out["matches"].append(describe(p, m, req.body, "app"))
    if not matches:
        out["verdict"] = "The app's value matches none of the listed mistakes. It may use a secret you did not supply."
    elif matches[0]["codes"]:
        out["verdict"] = "Cause found in the app: " + " + ".join(matches[0]["codes"]) + "."
    elif first["signature"] == "match":
        out["verdict"] = ("The app computes the right digest, so its comparison is at fault: check that it reads %s, handles the prefix %r and does not "
                          "compare bytes with text." % (p["signature_headers"][0], p["format"].get("prefix", p["format"].get("signature_key"))))
    else:
        out["verdict"] = "The app follows the documented recipe on the captured bytes, so the fault is in the body%s or secret it is given." % (", URL" if p["needs"] else "")
    return out
