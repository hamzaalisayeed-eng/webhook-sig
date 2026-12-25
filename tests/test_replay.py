"""replay and capture against small real servers on 127.0.0.1."""
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest import mock

from helper import SCRIPTS, Case, core, secrets

import whs_replay
import whsig

KEY = "local_test_key"
BODY = '{"id":"evt_1PxK7aLkdIwHu7ixUhU42b9Q","name":"Zoë","amount":5}'.encode()
FAST = {"settle": 0.0, "timeout": 10}


class Endpoint:
    """A Stripe-style handler written without the skill's code. Each flag switches on one mistake."""

    def __init__(self, reserialise=False, no_check=False, no_time=False, no_dedupe=False, crash=False, empty_key=False, always=None):
        self.count, self.seen, ep = 0, set(), self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, status, data=b""):
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.answer(200, str(ep.count).encode())

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if always:
                    return self.answer(always)
                m = re.match(r"t=(\d+),v1=([0-9a-f]{64})$", self.headers.get("Stripe-Signature") or "")
                if not no_check:
                    if not m:
                        return self.answer(500 if crash else 400)
                    data = json.dumps(json.loads(body), separators=(",", ":"), ensure_ascii=False).encode() if reserialise else body
                    good = [hmac.new(k, m.group(1).encode() + b"." + data, hashlib.sha256).hexdigest() for k in [KEY.encode()] + [b""] * empty_key]
                    if not any(hmac.compare_digest(g, m.group(2)) for g in good):
                        return self.answer(400)
                    if not no_time and abs(time.time() - int(m.group(1))) > 300:
                        return self.answer(400)
                ident = json.loads(body)["id"]
                if no_dedupe or ident not in ep.seen:
                    ep.seen.add(ident)
                    ep.count += 1
                self.answer(200)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Replay(Case):
    def run_on(self, **flags):
        ep = Endpoint(**flags)
        self.addCleanup(ep.close)
        rows = whs_replay.replay(core.find_provider("stripe"), secrets(KEY)[0], BODY, ep.url + "/hook", effect_url=ep.url + "/count", **FAST)
        return {r["case"]: r["result"] for r in rows}

    def test_good_endpoint(self):
        self.assertEqual(set(self.run_on().values()), {"pass"})

    def test_each_mistake_is_found_and_nothing_else(self):
        for flags, bad in (({"reserialise": True}, {"raw_body": "fail"}), ({"no_time": True}, {"stale_timestamp": "fail"}), ({"no_dedupe": True}, {"duplicate": "fail"}),
                           ({"empty_key": True}, {"empty_secret": "fail"}), ({"crash": True}, {"missing_signature": "warn"}),
                           ({"no_check": True}, dict.fromkeys(("tampered_body", "wrong_secret", "empty_secret", "missing_signature", "stale_timestamp"), "fail"))):
            with self.subTest(flags):
                self.assertEqual({k: v for k, v in self.run_on(**flags).items() if v != "pass"}, bad)

    def test_rejecting_everything_is_not_a_pass(self):
        r = self.run_on(always=401)
        self.assertEqual(r.pop("valid"), "fail")
        self.assertEqual(set(r.values()), {"inconclusive"})

    def test_provider_without_timestamp(self):
        ep = Endpoint(no_check=True)
        self.addCleanup(ep.close)
        rows = {r["case"]: r for r in whs_replay.replay(core.find_provider("github"), secrets(KEY)[0], BODY, ep.url, **FAST)}
        self.assertEqual((rows["stale_timestamp"]["result"], rows["duplicate"]["result"]), ("n/a", "unknown"))

    def test_only_loopback(self):
        for url in ("http://10.0.0.1/", "http://0.0.0.0:80/", "http://127.0.0.1@10.0.0.1/", "http://169.254.169.254/", "http://[::ffff:8.8.8.8]/"):
            with self.subTest(url), self.assertRaises(core.InputError):
                whs_replay.parse_target(url)
        answers = [(2, 1, 6, "", ("127.0.0.1", 0)), (2, 1, 6, "", ("93.184.216.34", 0))]
        with mock.patch("socket.getaddrinfo", return_value=answers), self.assertRaises(core.InputError):
            whs_replay.parse_target("http://localhost.example.com/")  # a name with one public address is refused
        for url in ("ftp://127.0.0.1/", "127.0.0.1:3000", "http://127.0.0.1:99999/"):
            with self.subTest(url), self.assertRaises(core.InputError):
                whs_replay.parse_target(url)
        self.assertEqual(whs_replay.parse_target("http://127.0.0.1:3000/a?b=1")["path"], "/a?b=1")

    def test_cases_are_what_they_claim(self):
        """Each bad request must fail verification, and its correctly signed twin must pass."""
        for name in ("stripe", "twilio", "linear", "square", "hubspot", "zendesk", "paddle", "github"):
            p = core.find_provider(name)
            signer = whs_replay.Signer(p, KEY.encode(), b'{"id":"1","webhookTimestamp":1}', "application/json", "http://localhost/x", "POST")

            def good(options):
                headers, data, url = signer.request(**options)
                json.loads(data)  # a rejection must come from the signature, not from broken JSON
                r = core.verify(p, core.Request(data, core.Headers(headers), "POST", url), [core.Secret("x", KEY.encode())], time.time())
                return r["signature"] == "match" and r["timestamp"]["status"] in ("fresh", "not_signed")
            self.assertTrue(good({"layout": whs_replay.canary}))
            for case, bad, control, _ in whs_replay.reject_cases(signer):
                with self.subTest(name, case=case):
                    self.assertEqual((good(bad), good(control)), (False, True))

    def custom(self, handle):
        """An endpoint whose whole behaviour is handle(headers, body) -> status."""
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                status = handle(self.headers, self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:%d/hook" % server.server_address[1]

    def endpoint(self, provider, window, signature=True, clock=True, conflict=False, delay=0.0, limit=None):
        sep, sig, ts, join = {"paddle": (";", "h1", "ts", b":"), "stripe": (",", "v1", "t", b".")}[provider]
        seen, calls = set(), []

        def handle(headers, body):
            calls.append(1)
            if limit and len(calls) > limit:
                return 429
            f = dict(x.split("=", 1) for x in (headers.get(provider.title() + "-Signature") or "").split(sep) if "=" in x)
            if ts not in f:
                return 400
            if signature and not hmac.compare_digest(hmac.new(KEY.encode(), f[ts].encode() + join + body, hashlib.sha256).hexdigest(), f.get(sig, "")):
                return 400
            if clock and abs(time.time() - int(f[ts])) > window:
                return 400
            ident = json.loads(body)["id"]
            if ident in seen and conflict:
                return 409
            seen.add(ident)
            time.sleep(delay)
            return 200
        return self.custom(handle)

    def results(self, provider, url, **kw):
        return {r["case"]: r["result"] for r in whs_replay.replay(core.find_provider(provider), secrets(KEY)[0], BODY, url, **dict(FAST, **kw))}

    def test_slow_handler_with_a_short_window(self):
        good = self.results("paddle", self.endpoint("paddle", 4, delay=1.3))
        self.assertEqual(good.pop("duplicate"), "unknown")
        self.assertEqual(set(good.values()), {"pass"})
        unsigned = self.results("paddle", self.endpoint("paddle", 4, delay=1.3, signature=False))
        self.assertEqual([unsigned[c] for c in ("tampered_body", "wrong_secret", "empty_secret")], ["fail"] * 3)

    def test_conflict_on_duplicates(self):
        good = self.results("stripe", self.endpoint("stripe", 300, conflict=True))
        self.assertEqual(good.pop("duplicate"), "warn")
        self.assertEqual(set(good.values()), {"pass"})
        self.assertEqual(self.results("stripe", self.endpoint("stripe", 300, conflict=True, clock=False))["stale_timestamp"], "fail")

    def test_unrelated_rejections_do_not_count(self):
        self.assertEqual(set(self.results("stripe", self.endpoint("stripe", 300, limit=2)).values()) - {"unknown"}, {"pass", "inconclusive"})
        r = self.results("stripe", self.endpoint("stripe", 300, limit=2))
        self.assertEqual({r[c] for c in ("raw_body", "tampered_body", "wrong_secret", "empty_secret", "missing_signature", "stale_timestamp")}, {"inconclusive"})
        self.assertEqual(whs_replay.judge_rejection(409)[0], "inconclusive")

    def test_ids_keep_their_form(self):
        for old, form in (
                ("6a8f5f28-54a1-4eb0-a98a-3111513fd4fc", r"6a8f5f28-54a1-4eb0-a98a-[0-9a-f]{12}"), ("6A8F5F28-54A1-4EB0-A98A-3111513FD4FC", r"6A8F5F28-54A1-4EB0-A98A-[0-9A-F]{12}"),
                ("0190163d-8694-739b-aea5-966c26f8ad91", r"0190163d-8694-739b-aea5-[0-9a-f]{12}"), ("evt_1PxK7aLkdIwHu7ixUhU42b9Q", r"evt_1PxK7aLkdIw[A-Za-z0-9]{12}Q"),
                ("01ARZ3NDEKTSV4RRFFQ69G5FAV", r"01ARZ3NDEKTSV[0-9A-HJKMNP-TV-Z]{12}V"), ("9m4e2mr0ui3e8a215n4g", r"9m4e2mr[0-9a-v]{12}g"), ("507f1f77bcf86cd799439011", r"507f1f77bcf8[0-9a-f]{12}"),
                ("Ev08MFMKH6", r"Ev[A-Z0-9]{7}6"), ("evt_12345678", r"evt_1\d{7}"), ("V1StGXR8_Z5jdHi6B-myT", r"V1StGXR8[\w-]{12}T"), ("ntf_01bkhzz1ehkyx8fa3wt8jh9b1w", r"ntf_01bkhzz1ehkyx[0-9a-z]{12}w")):
            for _ in range(50):
                new = whs_replay.similar_id(old)
                self.assertRegex(new, "^(?:%s)$" % form)
                self.assertNotEqual(new, old)
        for old in ("evt_1", "order-created", "subscription_created", "2024-01-01T10:00:00Z", "20240131", "00000000-0000-0000-0000-000000000000", "wamid.HBgLMTY1MDM4Nzk0Mzk=", "a b1234567", "\\u00e91234567", ""):
            self.assertIsNone(whs_replay.similar_id(old), old)
        for old in ("123456", "9007199254740991", "1700000000000"):
            for _ in range(50):
                new = whs_replay.similar_number(old)
                self.assertEqual((len(new), new[0], str(int(new))), (len(old), old[0], new))
                self.assertLess(int(new), 2 ** 53)
        for old in ("7", "-123456", "1234567.0", "1e10", "9007199254740993", "1234567890123456789"):
            self.assertIsNone(whs_replay.similar_number(old), old)

    def test_event_ids(self):
        body = b'{ "data": {"id": "obj_12345678", "x": [1, {"id": 2}]}, "id" : "evt_12345678", "event_id": 7123456, "delivery_id": "x", "n": 1.50 }'
        out, changed, left = whs_replay.fresh_ids(body, {"id", "event_id", "delivery_id"})
        self.assertRegex(out, rb'^\{ "data": \{"id": "obj_12345678", "x": \[1, \{"id": 2\}\]\}, "id" : "evt_1\d{7}", "event_id": 7\d{6}, "delivery_id": "x", "n": 1\.50 \}$')
        self.assertEqual((sorted(changed), left), (["event_id", "id"], ["delivery_id"]))
        for odd in (b"[1]", b"{", b'{"id"', b"", b"\xff", b'{"id": "a" "b"}'):
            self.assertEqual(whs_replay.fresh_ids(odd, {"id"}), (odd, [], []))
        ids, first = [], []
        r = self.results("github", self.custom(lambda h, b: first.append(b) or ids.append((h["X-GitHub-Delivery"], json.loads(b)["id"])) or 200))
        self.assertEqual(r["valid"], "pass")
        self.assertEqual(first[0], BODY)  # byte for byte
        self.assertEqual(ids[0], ids[1])  # the duplicate
        self.assertEqual(len(set(ids[1:])), len(ids) - 1)
        for guid, _ in ids:
            self.assertEqual(uuid.UUID(guid).version, 4)

    def square(self, accepts, dedupe=False):
        """A correct Square endpoint that validates the event id before the signature, as a schema validator would."""
        seen = set()

        def handle(headers, body):
            ident = json.loads(body)["event_id"]
            if not accepts(ident):
                return 422
            want = base64.b64encode(hmac.new(KEY.encode(), b"https://example.com/hook" + body, hashlib.sha256).digest()).decode()
            if not hmac.compare_digest(want, headers.get("x-square-hmacsha256-signature") or ""):
                return 403
            if dedupe and ident in seen:
                return 409
            seen.add(ident)
            return 200
        return self.custom(handle)

    UUID_BODY = b'{"merchant_id":"M1", "type":"payment.created", "event_id":"6a8f5f28-54a1-4eb0-a98a-3111513fd4fc", "data":{"id":"x"}}'

    def test_endpoint_that_requires_a_uuid(self):
        self.write("sq.json", self.UUID_BODY)

        def strict(ident):
            u = uuid.UUID(ident)
            return len(ident) == 36 and u.version == 4 and u.variant == uuid.RFC_4122
        args = ["replay", "--provider", "square", "--body", "sq.json", "--secret-env", "HOOK_KEY", "--url", "https://example.com/hook", "--target"]
        out = self.cli(*args, self.square(strict), env={"HOOK_KEY": KEY}, code=3)
        self.assertNotRegex(out, "FAIL|INCONCLUSIVE")
        self.assertEqual(out.count("PASS"), 6)
        self.assertIn("event id: `event_id` in the body was changed", out)
        self.assertIn("no failures; duplicates untested: to test them, add --effect-url URL", out)

    def test_endpoint_that_knows_only_the_given_id(self):
        only = "6a8f5f28-54a1-4eb0-a98a-3111513fd4fc".__eq__
        run = lambda url, info: {r["case"]: r for r in whs_replay.replay(core.find_provider("square"), secrets(KEY)[0], self.UUID_BODY, url, url="https://example.com/hook", info=info, **FAST)}
        info = {}
        rows = run(self.square(only), info)  # the given id works a second time, so it is used throughout
        self.assertEqual({r["result"] for r in rows.values()}, {"pass", "unknown", "n/a"})
        self.assertIn("refused a changed id", info["note"])
        self.assertEqual(info["changed"], [])
        rows = run(self.square(only, dedupe=True), info)
        self.assertEqual((rows["valid"]["result"], rows["tampered_body"]["result"]), ("pass", "inconclusive"))
        self.assertIn("`event_id` had been changed", rows["tampered_body"]["detail"])

    def test_second_run_against_the_same_app(self):
        url = self.endpoint("stripe", 300, conflict=True)
        for _ in range(2):
            r = self.results("stripe", url)
            self.assertEqual(r.pop("duplicate"), "warn")
            self.assertEqual(set(r.values()), {"pass"})
        ep = Endpoint()
        self.addCleanup(ep.close)
        for _ in range(2):
            rows = whs_replay.replay(core.find_provider("stripe"), secrets(KEY)[0], BODY, ep.url, effect_url=ep.url + "/count", **FAST)
            self.assertEqual({r["result"] for r in rows}, {"pass"})

    def test_cli(self):
        ep = Endpoint(no_time=True)
        self.addCleanup(ep.close)
        self.write("b.json", BODY)
        args = ["replay", "--provider", "stripe", "--body", "b.json", "--secret-env", "HOOK_KEY"]
        out = self.cli(*args, "--target", ep.url, code=1, env={"HOOK_KEY": KEY})
        self.assertRegex(out, r"FAIL +stale_timestamp")
        self.assertNotIn(KEY, out)
        self.cli(*args, "--target", "http://10.0.0.1/", code=2, env={"HOOK_KEY": KEY})
        self.assertIn("not this machine", self.err)
        good = Endpoint()
        self.addCleanup(good.close)
        self.assertRegex(self.cli(*args, "--target", good.url, code=3, env={"HOOK_KEY": KEY}), r"UNKNOWN +duplicate")
        self.cli(*args, "--target", good.url, "--effect-url", good.url + "/count", env={"HOOK_KEY": KEY})
        self.cli(*args, "--target", "http://127.0.0.1:1/", "--timeout", "3", code=2, env={"HOOK_KEY": KEY})


class Capture(Case):
    def test_bytes_survive_and_verify(self):
        p = core.find_provider("stripe")
        body = b'{\r\n "id": "evt\xc3\xab" }\n'
        headers, _ = core.sign(p, KEY.encode(), body)
        proc = subprocess.Popen([sys.executable, os.path.join(SCRIPTS, "whsig.py"), "capture", "--port", "0", "--out", "cap", "--count", "2", "--seconds", "60"],
                                cwd=self.dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "WHSIG_NO_TIPS": "1"})
        try:
            port = int(re.search(rb":(\d+) ", proc.stderr.readline()).group(1))
            for chunked in (False, True):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                h = dict(headers, Authorization="Bearer private")
                c.request("POST", "/hook?a=1", iter([body[:5], body[5:]]) if chunked else body, h, encode_chunked=chunked) if not chunked else \
                    c.request("POST", "/hook?a=1", iter([body[:5], body[5:]]), dict(h, **{"Transfer-Encoding": "chunked"}), encode_chunked=True)
                self.assertEqual(c.getresponse().status, 503)
                c.close()
            proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0)
        for n in (1, 2):
            with open(self.path("cap/capture-%03d.body" % n), "rb") as f:
                self.assertEqual(f.read(), body)
            with open(self.path("cap/capture-%03d.headers" % n), "rb") as f:
                self.assertNotIn(b"private", f.read())
            self.cli("verify", "--body", "cap/capture-%03d.body" % n, "--headers", "cap/capture-%03d.headers" % n, "--secret-env", "HOOK_KEY", "--received-at", "now", env={"HOOK_KEY": KEY})

    def raw(self, data):
        saved, ports = [], []
        t = threading.Thread(target=lambda: saved.extend(whs_replay.capture(0, self.path("raw"), 1, 30, 503, lambda text: ports.append(int(re.search(r":(\d+) ", text).group(1))))))
        t.start()
        while not ports:
            time.sleep(0.02)
        with socket.create_connection(("127.0.0.1", ports[0]), timeout=30) as c:
            c.sendall(data)
            c.shutdown(socket.SHUT_WR)
            answer = c.recv(100)
        t.join(30)
        with open(saved[0]["headers"], encoding="latin-1") as f:
            return saved[0], answer, f.read()

    def test_truncated_body_is_marked(self):
        for head, tail in ((b"Content-Length: 100", b'{"a":1}'), (b"Transfer-Encoding: chunked", b'64\r\n{"a":1}'), (b"Transfer-Encoding: chunked", b'7\r\n{"a":1}\r\n')):
            saved, answer, _ = self.raw(b"POST /h HTTP/1.1\r\nHost: x\r\n" + head + b"\r\n\r\n" + tail)
            self.assertFalse(saved["complete"])
            self.assertIn(b" 400 ", answer)
        self.assertTrue(self.raw(b'POST /h HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\n{"a":1}')[0]["complete"])

    def test_plain_secrets_in_headers_are_redacted(self):
        names = ("X-Gitlab-Token", "X-Telegram-Bot-Api-Secret-Token", "Authorization", "Cookie", "X-Api-Key")
        keep = ("X-Twilio-Signature", "X-Shopify-Hmac-Sha256", "I-Twilio-Idempotency-Token")
        _, _, text = self.raw(b"POST /h HTTP/1.1\r\n" + b"".join(b"%s: VAL%d\r\n" % (n.encode(), i) for i, n in enumerate(names + keep)) + b"\r\n")
        for i, n in enumerate(names + keep):
            self.assertEqual("VAL%d" % i in text, n in keep, n)

    def test_secrets_in_the_query_string(self):
        saved, _, text = self.raw(b"POST /h?token=VAL1&a=1&api_key=VAL2&%74oken=VAL3&bodySHA256=ab HTTP/1.1\r\nReferer: http://x/?secret=VAL4\r\n\r\n")
        self.assertNotIn("VAL", text)
        self.assertIn("&a=1&", text)
        self.assertIn("bodySHA256=ab", text)
        self.assertEqual((saved["query_redacted"], saved["url_signed_by"]), (True, None))
        saved, _, text = self.raw(b"POST /h?token=VAL1 HTTP/1.1\r\nX-Twilio-Signature: abc\r\n\r\n")
        self.assertNotIn("VAL", text)
        self.assertEqual((saved["query_redacted"], saved["url_signed_by"]), (True, "Twilio"))
        self.assertFalse(self.raw(b"POST /h?a=1 HTTP/1.1\r\nX-Twilio-Signature: abc\r\n\r\n")[0]["query_redacted"])

    def test_unverifiable_capture_is_announced(self):
        with mock.patch.object(whs_replay, "capture", return_value=[{"body": "c.body", "headers": "c.headers", "bytes": 1, "method": "POST", "path": "/h", "complete": True,
                                                                      "query_redacted": True, "url_signed_by": "Twilio"}]), mock.patch("builtins.print") as shown:
            whsig.main(["capture", "--out", "x"])
        self.assertIn("Twilio signs the URL, so these files alone cannot be verified", str(shown.call_args_list))


if __name__ == "__main__":
    unittest.main()
