"""Loopback-only tools: `replay` sends signed good and bad requests, `capture` records one exactly as it arrives."""
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import string
import time
import urllib.parse
import uuid

import whs_core as core
import whs_diagnose as diag

RESPONSE_LIMIT = 256 * 1024


def loopback_address(host):
    """The IP to connect to, or InputError. Resolves once and connects to that result, so DNS cannot change it later."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = [i[4][0].split("%")[0] for i in infos]
    except (OSError, UnicodeError):
        raise core.InputError("cannot resolve the target host")
    if not ips or not all(ipaddress.ip_address(ip).is_loopback for ip in ips):
        raise core.InputError("refused: the target is not this machine. replay only sends to localhost, 127.0.0.0/8 or ::1")
    return ips


def parse_target(url, what="--target"):
    core.check_url(url, what)
    u = urllib.parse.urlsplit(url)
    port = core.url_port(url) or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    if not path.isascii():
        raise core.InputError("%s contains non-ASCII characters; percent-encode them" % what)
    return {"scheme": u.scheme, "host": u.hostname, "port": port, "path": path, "ips": loopback_address(u.hostname)}


def send(target, method, path, headers, body, timeout):
    """One request, no redirects, no proxies. Returns (status, body bytes, seconds) or raises OSError."""
    error = None
    for ip in target["ips"]:
        if target["scheme"] == "https":  # loopback only, so a self-signed development certificate is fine
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, target["port"], timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, target["port"], timeout=timeout)
        try:
            conn.connect()
        except OSError as e:
            error = e
            conn.close()
            continue
        try:
            start = time.monotonic()
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            host = "[%s]" % target["host"] if ":" in target["host"] else target["host"]
            conn.putheader("Host", "%s:%d" % (host, target["port"]))
            for name, value in headers:
                conn.putheader(name, value)
            if method != "GET":
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body if method != "GET" else None)
            r = conn.getresponse()
            data = r.read(RESPONSE_LIMIT)
            return r.status, data, time.monotonic() - start
        except (http.client.HTTPException, ValueError) as e:
            raise OSError("bad HTTP response: %s" % type(e).__name__)
        finally:
            conn.close()
    raise error or OSError("no address")


# ---------------------------------------------------------------- cases

def tamper(body, form):
    """Changes the meaning while keeping the syntax valid, so a rejection comes from the signature and not the parser."""
    if form:
        return body + (b"&" if body else b"") + b"whsig_tampered=1"
    m = re.match(rb"\s*\{\s*(\})?", body)
    if m and diag.parse_json(body) is not None:
        at = body.index(b"{") + 1
        return body[:at] + b'"whsig_tampered":true' + (b"" if m.group(1) else b",") + body[at:]
    return body + b" tampered"


def canary(body):
    """Same JSON data in an unusual but valid layout. An endpoint that re-serialises will fail to verify it."""
    tree = diag.parse_json(body)
    if not isinstance(tree, list) or len(body) > diag.JSON_LIMIT:
        return None
    return diag.write_json(tree, "tab", "upper", True, False, False).encode("utf-8", "surrogatepass") + b"\n"


def set_body_time(p, body, epoch):
    if not p["body_timestamp"]:
        return body
    return re.sub(rb'("' + p["body_timestamp"].encode() + rb'"\s*:\s*)\d{1,17}',
                  lambda m: m.group(1) + core.now_text(p["timestamp_unit"], epoch).encode(), body)


ID_FIELDS = ("id", "event_id", "eventId", "notification_id", "delivery_id")


def top_level(text):
    """[(key, start, end)] of the values of a JSON object, so one can be replaced without touching the rest."""
    space = re.compile(r"[ \t\r\n]*").match
    decoder, out = json.JSONDecoder(), []
    try:
        pos = space(text).end()
        if text[pos] != "{":
            return []
        pos = space(text, pos + 1).end()
        while text[pos] != "}":
            key, pos = json.decoder.scanstring(text, pos + 1)
            start = space(text, space(text, pos).end() + 1).end()
            _, end = decoder.raw_decode(text, start)
            out.append((key, start, end))
            pos = space(text, end).end()
            if text[pos] == ",":
                pos = space(text, pos + 1).end()
        return out
    except (ValueError, IndexError, RecursionError):
        return []


def vary(text, positions, letters, digits="0123456789"):
    """Replaces the characters at the positions, each by one of its own kind: digit, lower case or upper case."""
    out = list(text)
    for i in positions:
        out[i] = secrets.choice(digits if out[i].isdigit() else letters if out[i].islower() else letters.upper())
    return "".join(out)


def similar_id(old):
    """Another id of the same length, prefix and alphabet, or None if the form is not one that can be changed safely.
    Only the end is touched, where the common formats keep their random part."""
    uuid = re.search(r"([0-9a-f]{8}-(?:[0-9a-f]{4}-){3})([0-9a-f]{12})(\}?)$", old, re.I)
    if uuid:  # version and variant are in the part that stays
        if len(set(uuid.group(1) + uuid.group(2))) == 2:
            return None  # the nil or max UUID, which has a meaning of its own
        tail = secrets.token_hex(6)
        return old[:uuid.start(2)] + (tail.upper() if re.search("[A-F]", old[uuid.start():]) else tail) + uuid.group(3)
    if not re.match(r"^[A-Za-z0-9_.:-]+$", old):
        return None
    run = re.search(r"[A-Za-z0-9]*$", old).group()
    start = len(old) - len(run)
    if len(run) < 6:
        nano = re.match(r"^(?:[a-z]{2,8}_)?(?=[\w-]{21}$)(?=.*[a-z])(?=.*[A-Z])(?=.*\d)", old)
        if not nano:
            return None
        spots = [i for i in range(max(nano.end(), len(old) - 13), len(old) - 1) if old[i] not in "_-"]
        return vary(old, spots, "abcdefghjkmnpqrstv", "234567")
    if not re.search(r"\d", run) or re.match(r"^[A-Za-z]*(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:[0-2]\d|3[01])(?:\d{4}|\d{6})?$", run):
        return None  # a word or a date
    if run.isdigit():
        return vary(old, range(max(start + 1, len(old) - 12), len(old)), "")
    first = start + len(re.match(r"[A-Za-z]{0,4}", run).group())  # a prefix without a separator, such as Ev or WH
    if re.match(r"^(?:[0-9a-f]+|[0-9A-F]+)$", run):
        spots, letters, digits = range(max(first, len(old) - 12), len(old)), "abcdef", "0123456789"
    else:  # letters and digits found in every base32, base58 and base62 alphabet; the last one may hold padding bits
        spots, letters, digits = range(max(first, len(old) - 13), len(old) - 1), "abcdefghjkmnpqrstv", "234567"
    return vary(old, spots, letters, digits) if len(spots) >= 5 else None


def similar_number(old):
    """Another whole number with as many digits, exact in JavaScript too, or None."""
    if not re.match(r"^[1-9]\d{5,15}$", old) or int(old) >= 2 ** 53:
        return None
    while True:
        new = vary(old, range(max(1, len(old) - 12), len(old)), "")
        if int(new) < 2 ** 53:
            return new


def fresh_ids(body, fields):
    """Gives the event another id of the same form. Returns (body, fields changed, fields left because it was not safe)."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return body, [], []
    changed, left, new_ids = [], [], {}
    for key, start, end in reversed(top_level(text)):
        old = text[start:end]
        if key not in fields or old in ("null", '""'):
            continue
        if old not in new_ids:  # two fields with the same id keep the same id
            new = similar_id(old[1:-1]) if old[0] == '"' else similar_number(old)
            new_ids[old] = new and ('"%s"' % new if old[0] == '"' else new)
        if new_ids[old]:
            text = text[:start] + new_ids[old] + text[end:]
        (changed if new_ids[old] else left).append(key)
    return text.encode("utf-8"), changed, left


def header_id(p):
    """An id for the provider's message id header, in the form that provider uses."""
    if p["id"] in ("github", "gitlab", "linear", "shopify", "twilio"):
        return str(uuid.uuid4())
    size = 14 if p["id"] == "razorpay" else 27
    return ("" if size == 14 else "msg_") + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(size))


class Signer:
    """Signs one request at a time, immediately before it is sent. Number 0 is the event as given; every other number
    is the same event under another id."""

    def __init__(self, p, key, body, content_type, url, method, id_field=None):
        self.p, self.key, self.body, self.content_type, self.url, self.method = p, key, body, content_type, url, method
        self.form = "x-www-form-urlencoded" in content_type
        known = id_field or (p["dedupe"] or {}).get("json")
        self.fields = {known} if known else set(ID_FIELDS)
        self.count, self.events, self.keep = 0, {}, False
        _, self.changed, self.left = (body, [], []) if self.form else fresh_ids(body, self.fields)
        self.header = p["id_header"] or (p["dedupe"] or {}).get("header")
        self.body_time = p["body_timestamp"] if set_body_time(p, body, 1) != body else None
        if id_field and not self.form and not self.changed + self.left:
            raise core.InputError("--id-field: the body has no such top-level field")

    def event(self, number):
        """(body, header id) of an event; asking again gives the same."""
        if number not in self.events:
            body = self.body
            while number and self.changed and not self.keep:
                body = fresh_ids(self.body, self.fields)[0]
                if body != self.body and body not in [b for b, _ in self.events.values()]:
                    break
            self.events[number] = body, header_id(self.p)
        return self.events[number]

    def id_hint(self):
        """What to say when a correctly signed request with a changed id was refused."""
        if self.changed and not self.keep:
            return "; its id in `%s` had been changed, which may be the cause" % "`, `".join(self.changed)
        return ""

    def id_note(self):
        if self.keep:
            return "`%s` was left as given: the endpoint refused a changed id" % "`, `".join(self.changed)
        parts = []
        if self.changed:
            parts.append("`%s` in the body was changed for each request except `valid` and `duplicate` (same length and format)" % "`, `".join(self.changed))
        if self.left:
            parts.append("`%s` was not changed, because its form does not allow a safe change" % "`, `".join(self.left))
        if self.header:
            parts.append("%s is made up" % self.header)
        return "; ".join(parts) or "no event id found in the body, so nothing was changed (name the field with --id-field)"

    def request(self, layout=None, key=None, age=0, spoil=None, unsigned=False, number=None):
        """Returns (headers, body, URL as signed). `layout` changes the body before signing, `spoil` after."""
        if number is None:
            self.count += 1
            number = self.count
        now = time.time() - age
        event, ident = self.event(number)
        body = set_body_time(self.p, event, now)
        if layout:
            body = layout(body)
        headers, url = core.sign(self.p, self.key if key is None else key, body, self.content_type, core.now_text(self.p["timestamp_unit"], now),
                                 ident, self.url, self.method)
        if spoil:
            body = spoil(body)
        if unsigned:
            names = {h.lower() for h in self.p["signature_headers"]}
            headers = [h for h in headers if h[0].lower() not in names]
        return headers, body, url


def reject_cases(signer):
    """[(name, request options, options of the control request, note)]. The control is the same request, correctly
    signed: only if the endpoint accepts it does a rejection say anything about the signature or the age."""
    change = lambda b: tamper(b, signer.form)
    p = signer.p
    window = (p["tolerance_seconds"] or core.DEFAULT_TOLERANCE) + 3600
    cases = [("tampered_body", {"spoil": change}, {"layout": change}, "body changed after signing"),
             ("wrong_secret", {"key": b"whsig-wrong-secret-0123456789abcdef"}, {}, "signed with another secret"),
             ("empty_secret", {"key": b""}, {}, "signed with an empty key; accepted if the app's secret is unset"),
             ("missing_signature", {"unsigned": True}, {}, "no signature header")]
    if "{timestamp}" in p["signed"] or p["body_timestamp"] and core.body_time(p, signer.body):
        cases.append(("stale_timestamp", {"age": window}, {}, "correctly signed, %d minutes old" % (window // 60)))
    return cases


def probe(effect_target, effect_file, timeout):
    """A fingerprint of the handler's side effect, or None."""
    if effect_file:
        try:
            with open(effect_file, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except FileNotFoundError:
            return "absent"
        except OSError as e:
            raise core.InputError("cannot read the effect file: %s" % (e.strerror or e))
    if effect_target:
        try:
            status, data, _ = send(effect_target, "GET", effect_target["path"], [], b"", timeout)
        except OSError as e:
            raise core.InputError("the effect URL did not answer: %s" % e)
        if status != 200:
            raise core.InputError("the effect URL answered %d instead of 200" % status)
        return hashlib.sha256(data).hexdigest()
    return None


ACCEPT_FAILURES = {404: "no such route", 405: "the route does not accept this method", 403: "possibly CSRF protection or an IP filter", 419: "CSRF protection"}
UNRELATED = {408: "a timeout", 409: "a duplicate or conflict", 413: "a size limit", 415: "a content type", 425: "a retry", 429: "a rate limit"}


def judge_rejection(status):
    """For a request whose correctly signed twin was accepted."""
    if 200 <= status < 300:
        return "fail", "the endpoint accepted it"
    if status in UNRELATED:
        return "inconclusive", "answered %d, which is about %s and not the signature" % (status, UNRELATED[status])
    if status >= 500:
        return "warn", "rejected by an error (%d) rather than a clean 4xx; many providers would retry it" % status
    if status < 400:
        return "warn", "answered %d, which is not a clear rejection" % status
    return "pass", ""


def replay(p, secret, body, target_url, content_type="application/json", url=None, method="POST", timeout=10.0,
           effect_url=None, effect_file=None, only=None, settle=0.5, id_field=None, info=None):
    """Returns the list of case results. `info`, a dict, receives what was changed in the event."""
    target = parse_target(target_url)
    effect_target = parse_target(effect_url, "--effect-url") if effect_url else None
    key = core.derive_key(p, secret.value)
    if key is None:
        raise core.InputError("%s is not valid %s, which %s secrets are" % (secret.label, p["secret"], p["name"]))
    signer = Signer(p, key, body, content_type, url or target_url, method, id_field)
    rejects = reject_cases(signer)
    names = ["valid", "duplicate", "raw_body"] + [c[0] for c in rejects]
    if only and set(only) - set(names):
        raise core.InputError("unknown or inapplicable --case; choose from " + ", ".join(names))
    wanted = lambda name: not only or name in only
    results = []

    def deliver(options):
        headers, data, signed_url = signer.request(**options)
        path = target["path"]
        if p["id"] == "twilio":  # the bodySHA256 parameter travels in the URL
            extra = re.search(r"[?&](bodySHA256=[0-9a-f]+)", signed_url)
            if extra and "bodySHA256=" not in path:
                path += ("&" if "?" in path else "?") + extra.group(1)
        return send(target, method, path, headers, data, timeout)[0]

    def reason(e):
        return "timed out" if isinstance(e, (socket.timeout, TimeoutError)) else getattr(e, "strerror", None) or str(e) or type(e).__name__

    def row(name, expected, note):
        results.append({"case": name, "expected": expected, "note": note, "status": None, "result": "inconclusive", "detail": ""})
        return results[-1]

    # valid: the event exactly as given. Then the same event again with a fresh signature, as a provider's retry would be
    r = row("valid", "accept", "")
    start_state = probe(effect_target, effect_file, timeout)
    event = 0
    try:
        r["status"] = deliver({"number": 0})
        if r["status"] == 409 and signer.changed:  # probably known from an earlier run
            event = 1
            r["status"] = deliver({"number": 1})
            signer.count = 1
    except OSError as e:
        raise core.InputError("no answer from the target (%s). Is the server running?" % reason(e))
    base_ok = 200 <= r["status"] < 300
    if base_ok:
        r["result"] = "pass"
        if event:
            r["note"] = "the event as given got 409, as if already processed, so `%s` was changed" % "`, `".join(signer.changed)
    elif r["status"] == 409 and not event:
        r["detail"] = "answered 409, as if this event was already processed; use an event the app has not seen"
    else:
        r["result"], r["detail"] = "fail", ACCEPT_FAILURES.get(r["status"], "a correctly signed request was not accepted")
        if event:
            r["detail"] += signer.id_hint()
        elif signer.header and r["status"] not in ACCEPT_FAILURES:
            r["detail"] += "; the id in %s is made up, which may be the cause if the app checks it" % signer.header
    seen_state = None
    if start_state is not None:
        time.sleep(settle)
        seen_state = probe(effect_target, effect_file, timeout)
        if base_ok and seen_state == start_state and not event and signer.changed and wanted("duplicate"):
            try:  # accepted without effect: perhaps known from an earlier run, so try it as a new event
                if 200 <= deliver({"number": 1}) < 300:
                    event = signer.count = 1
                    time.sleep(settle)
                    seen_state = probe(effect_target, effect_file, timeout)
            except OSError:
                pass
        r["effect_seen"] = seen_state != start_state
    if wanted("duplicate"):
        d = row("duplicate", "acknowledge, process once", "the same event sent a second time")
        if not base_ok:
            d["detail"] = "the valid request was not accepted"
        else:
            try:
                d["status"] = deliver({"number": event})
            except OSError as e:
                d["detail"] = "no HTTP answer: %s" % reason(e)
            if d["status"]:
                ok = 200 <= d["status"] < 300
                again = None
                if r.get("effect_seen"):
                    time.sleep(settle)
                    again = probe(effect_target, effect_file, timeout) != seen_state
                if again:
                    d.update(result="fail", detail="the side effect happened a second time")
                elif not ok:
                    d.update(result="warn", detail="answered %d; providers retry until they get 2xx, so acknowledge duplicates" % d["status"])
                elif again is None:
                    d.update(result="unknown", detail="the valid request did not change the effect, so there is nothing to compare" if seen_state is not None else
                             "answered 2xx, but HTTP cannot show whether it was processed twice; use --effect-url or --effect-file")
                else:
                    d["result"] = "pass"

    odd = None if signer.form else canary(body)
    plain, plain_error = None, ""
    if base_ok and (odd is not None and wanted("raw_body") or signer.changed and any(wanted(c[0]) for c in rejects)):
        try:
            plain = deliver({})
            if signer.changed and plain >= 300 and plain not in UNRELATED:
                signer.keep = True  # does it accept the id as given a second time?
                again = deliver({})
                signer.keep = 200 <= again < 300
                plain = again if signer.keep else plain
        except OSError as e:
            signer.keep, plain_error = False, "no HTTP answer: %s" % reason(e)
    if wanted("raw_body"):
        c = row("raw_body", "accept", "same JSON, unusual layout; fails if the app re-serialises the body")
        if odd is None:
            c.update(result="n/a", detail="the body is not JSON")
        elif not base_ok:
            c["detail"] = "the valid request was not accepted either"
        else:
            try:
                if plain is None:
                    raise OSError(0, plain_error)
                if 200 <= plain < 300:
                    c["status"] = deliver({"layout": canary})
                if not 200 <= plain < 300:
                    c["detail"] = "a second ordinary request got %d, so the layout is not what matters%s" % (plain, signer.id_hint())
                elif 200 <= c["status"] < 300:
                    c["result"] = "pass"
                elif c["status"] in UNRELATED:
                    c["detail"] = "answered %d, which is about %s and not the signature" % (c["status"], UNRELATED[c["status"]])
                else:
                    c.update(result="fail", detail="the ordinary layout was accepted but this one was not: the app is not verifying the raw bytes")
            except OSError as e:
                c["detail"] = "no HTTP answer: %s" % reason(e)
    for name, options, control, note in rejects:
        if not wanted(name):
            continue
        c = row(name, "reject", note)
        if not base_ok:
            c["detail"] = "the valid request was not accepted either, so this proves nothing"
            continue
        try:
            twin = deliver(control)
            c["status"] = deliver(options)
        except OSError as e:
            c["detail"] = "no HTTP answer: %s" % reason(e)
            continue
        c["control_status"] = twin
        c["result"], c["detail"] = judge_rejection(c["status"])
        if c["result"] != "fail" and not 200 <= twin < 300:
            c.update(result="inconclusive", detail="the same request, correctly signed, got %d, so this proves nothing%s" % (
                twin, signer.id_hint() or (". The event id could not be changed: use an event with a realistic id, or name its field with --id-field" if twin == 409 else "")))
    if wanted("stale_timestamp") and "stale_timestamp" not in names:
        row("stale_timestamp", "n/a", "").update(result="n/a", detail="%s; only duplicate detection stops a replay" % (
            "the body has no %s field" % p["body_timestamp"] if p["body_timestamp"] else "%s signs no timestamp" % p["name"]))
    if info is not None:
        info.update(changed=[] if signer.keep else signer.changed, left_as_given=signer.left + (signer.changed if signer.keep else []),
                    header=signer.header, body_time=signer.body_time, note=signer.id_note())
    return results


# ---------------------------------------------------------------- capture

REDACT = re.compile(r"authorization|cookie|token|secret|password|passwd|api-?key|credential", re.I)
KEEP = re.compile(r"signature|hmac|idempotency", re.I)  # needed to verify, and not a shared secret


QUERY = re.compile(r"token|secret|passw|pwd|api[-_]?key|auth|credential|session|jwt|bypass|^(?:key|code|sig|signature)$", re.I)


def redact_query(text):
    """The text with the values of secret-looking query parameters replaced."""
    return re.sub(r"([?&;])([^=&;?#\s]+)=([^&;#\s]+)",
                  lambda m: m.group(1) + m.group(2) + "=[redacted]" if QUERY.search(urllib.parse.unquote_plus(m.group(2))) else m.group(), text)


def redact(name, value):
    if KEEP.search(name):
        return re.sub(r"\s+", " ", value)
    return "[redacted]" if REDACT.search(name) else redact_query(re.sub(r"\s+", " ", value))


def capture(port, out_dir, count, seconds, status, announce=lambda text: None):
    """Records up to `count` requests on 127.0.0.1. Returns the list of saved files."""
    os.makedirs(out_dir, exist_ok=True)
    saved = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, *args):
            pass

        def _read(self, size):
            """Up to `size` bytes; fewer if the sender stops or goes quiet."""
            out = b""
            try:
                while len(out) < size:
                    part = self.rfile.read1(min(65536, size - len(out)))
                    if not part:
                        break
                    out += part
            except OSError:
                pass
            return out

        def _body(self):
            """Returns (body, whether it is complete)."""
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                out = b""
                while True:
                    try:
                        size = int(self.rfile.readline(1024).split(b";")[0].strip(), 16)
                    except (ValueError, OSError):
                        return out, False
                    if size == 0:
                        while self.rfile.readline(65536).strip():
                            pass
                        return out, True
                    if size < 0 or len(out) + size > core.MAX_BODY:
                        raise ValueError
                    part = self._read(size)
                    out += part
                    if len(part) < size:
                        return out, False
                    self.rfile.readline(1024)
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 <= size <= core.MAX_BODY:
                raise ValueError
            body = self._read(size)
            return body, len(body) == size

        def handle_any(self):
            self.close_connection = True
            try:
                body, complete = self._body()
            except (ValueError, OSError):
                self.send_error(400)
                return
            n = 1
            while True:
                stem = os.path.join(out_dir, "capture-%03d" % n)
                try:
                    with open(stem + ".body", "xb") as f:
                        f.write(body)
                    break
                except FileExistsError:
                    n += 1
            path = redact_query(self.path)
            url_signed = [p["name"] for p in core.load_providers() if p["needs"] and any(self.headers.get(h) for h in p["signature_headers"])]
            lines = ["%s %s HTTP/1.1" % (self.command, path)]
            lines += ["%s: %s" % (k, redact(k, v)) for k, v in self.headers.items()]
            with open(stem + ".headers", "w", encoding="latin-1", errors="replace", newline="\n") as f:
                f.write("\n".join(lines) + "\n")
            saved.append({"body": stem + ".body", "headers": stem + ".headers", "bytes": len(body), "method": self.command, "path": self.path.split("?")[0], "complete": complete,
                          "query_redacted": path != self.path, "url_signed_by": url_signed[0] if url_signed else None})
            self.send_response(status if complete else 400)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    try:
        server = http.server.HTTPServer(("127.0.0.1", port), Handler)
    except (OSError, OverflowError) as e:
        raise core.InputError("cannot listen on 127.0.0.1:%d (%s)" % (port, getattr(e, "strerror", None) or e))
    server.timeout = 0.5
    end = time.monotonic() + seconds
    announce("listening on http://127.0.0.1:%d for up to %d s" % (server.server_address[1], seconds))
    try:
        while len(saved) < count and time.monotonic() < end:
            server.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return saved
