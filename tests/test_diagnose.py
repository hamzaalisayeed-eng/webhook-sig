"""Each known mistake is made here with ordinary library calls, then diagnose has to name it."""
import base64
import gzip
import hashlib
import hmac
import json
import shutil
import subprocess
import time
import unittest
import urllib.parse

from helper import Case, core, request, secrets, vectors

import whs_diagnose as diag

BODY = ('{\n  "id": "evt_1",\n  "name": "Zoë & <Sons>",\n  "url": "https://example.com/a",\n  "amount": 12.50,\n'
        '  "nested": {"list": [1, 2, {}], "empty": []}\n}').encode()
FLAT = b'{"id":"evt_1","name":"Zo\xc3\xab","url":"https://example.com/a","amount":12.5,"list":[1,2]}'
KEY = "test_key_123"


def mac(key, data, algo="sha256"):
    return hmac.new(key.encode() if isinstance(key, str) else key, data, algo)


def github(sent, captured, held=(KEY,), signer=KEY, **kw):
    """A GitHub-style request signed over `sent`, of which the user captured `captured`."""
    h = {"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=" + mac(signer, sent).hexdigest()}
    h.update(kw.pop("headers", {}))
    return diag.diagnose(core.find_provider("github"), request(captured, h), secrets(*held), **kw)


class Cause(unittest.TestCase):
    def codes(self, result, app=False):
        block = result["app"] if app else result
        self.assertTrue(block["matches"], block["verdict"])
        return [c["code"] for c in block["matches"][0]["causes"]]

    def assertCause(self, result, *want, app=False):
        self.assertEqual(sorted(self.codes(result, app)), sorted(want))


class BodyCauses(Cause):
    def test_transformations(self):
        pretty = json.dumps(json.loads(FLAT), indent=2, ensure_ascii=False).encode()
        latin = FLAT.decode("utf-8")
        cases = [
            ("BODY_TRAILING_NEWLINE", FLAT, FLAT + b"\n"), ("BODY_TRAILING_NEWLINE", FLAT, FLAT + b"\r\n"), ("BODY_TRAILING_NEWLINE", FLAT + b"\n", FLAT),
            ("BODY_LINE_ENDINGS", pretty, pretty.replace(b"\n", b"\r\n")), ("BODY_LINE_ENDINGS", pretty.replace(b"\n", b"\r\n"), pretty),
            ("BODY_BOM", FLAT, b"\xef\xbb\xbf" + FLAT), ("BODY_BOM", b"\xef\xbb\xbf" + FLAT, FLAT),
            ("BODY_CHARSET", FLAT, latin.encode("utf-16")), ("BODY_CHARSET", FLAT, latin.encode("latin-1")), ("BODY_CHARSET", FLAT, FLAT.decode("latin-1").encode()),
            ("BODY_CHARSET", FLAT, FLAT.decode("cp1252").encode()),
            ("BODY_COMPRESSED", FLAT, gzip.compress(FLAT)), ("BODY_WRAPPED", FLAT, base64.b64encode(FLAT)), ("BODY_WRAPPED", FLAT, json.dumps(FLAT.decode()).encode()),
            ("BODY_WRAPPED", FLAT, b"%x\r\n" % len(FLAT) + FLAT + b"\r\n0\r\n\r\n"),
        ]
        for code, sent, captured in cases:
            with self.subTest(code, captured=captured[:20]):
                result, rebuilt = github(sent, captured)
                self.assertCause(result, code)
                self.assertEqual(rebuilt, sent)

    def test_reserialised_and_reconstructed(self):
        obj = json.loads(FLAT)
        for sent in (json.dumps(obj, indent=2, ensure_ascii=False), json.dumps(obj, indent=4), json.dumps(obj), json.dumps(obj, indent="\t"),
                     json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), json.dumps(obj, indent=2) + "\n"):
            with self.subTest(sent[:30]):
                result, rebuilt = github(sent.encode(), FLAT)
                self.assertCause(result, "BODY_RESERIALISED")
                self.assertEqual(rebuilt, sent.encode())

    def test_go_html_escaping(self):
        captured = b'{"q":"a<b>&c"}'
        self.assertCause(github(b'{"q":"a\\u003cb\\u003e\\u0026c"}', captured)[0], "BODY_RESERIALISED")

    def test_two_causes(self):
        self.assertCause(github(FLAT, FLAT + b"\n", held=(KEY + "\n",))[0], "BODY_TRAILING_NEWLINE", "SECRET_WHITESPACE")

    def test_real_change_is_not_explained_away(self):
        result, rebuilt = github(FLAT, FLAT.replace(b"evt_1", b"evt_2"))
        self.assertEqual((result["matches"], rebuilt), ([], None))
        self.assertTrue(result["tried"]["complete"])
        self.assertIn("a secret you did not supply", result["not_ruled_out"])

    def test_valid_requests_give_no_findings(self):
        for v in vectors():
            with self.subTest(v["provider"]):
                r, rebuilt = diag.diagnose(core.find_provider(v["provider"]), request(v["body"], v["headers"], v["url"]), secrets(v["secret"]))
                self.assertEqual((r["findings"], r["matches"], rebuilt), ([], [], None))
                self.assertEqual(r["documented_check"]["signature"], "match")


class SecretCauses(Cause):
    def test_secret_forms(self):
        for code, held in (("SECRET_WHITESPACE", KEY + "\n"), ("SECRET_WHITESPACE", "  " + KEY), ("SECRET_WHITESPACE", KEY + "\\n"), ("SECRET_QUOTES", '"%s"' % KEY),
                           ("SECRET_ASSIGNMENT", "GITHUB_SECRET=" + KEY)):
            with self.subTest(held):
                self.assertCause(github(FLAT, FLAT, held=(held,))[0], code)

    def test_other_supplied_secret(self):
        result, _ = github(FLAT, FLAT, held=("wrong", KEY))
        self.assertEqual([f["code"] for f in result["findings"]], ["SECRET_OTHER"])
        self.assertIn("env:S2", result["verdict"])
        self.assertCause(github(FLAT, FLAT + b"\n", held=("wrong", KEY))[0], "SECRET_OTHER", "BODY_TRAILING_NEWLINE")

    def test_unknown_secret_is_not_searched_for(self):
        result, _ = github(FLAT, FLAT, held=("a",), signer="b")
        self.assertEqual(result["matches"], [])

    def test_stripe_hints(self):
        ts = "1700000000"
        head = "t=%s,v1=%s,secret=whsec_****%s,destination=we_1,payload=%s" % (ts, mac("whsec_realABCD", ts.encode() + b"." + FLAT).hexdigest(), "ABCD", hashlib.sha256(FLAT).hexdigest()[-8:])
        run = lambda body, *held: diag.diagnose(core.find_provider("stripe"), request(body, {"Stripe-Signature": head}), secrets(*held))[0]
        r = run(FLAT, "whsec_other")
        self.assertEqual(r["body_state"], "intact")
        self.assertIn("secret is most likely the wrong one", r["verdict"])
        self.assertIn("STRIPE_SECRET_HINT", [f["code"] for f in r["facts"]])
        self.assertEqual(run(FLAT.replace(b"12.5", b"12.6"), "whsec_realABCD")["body_state"], "changed")


class AppCauses(Cause):
    """The capture is valid; the app computed something else and logged it."""

    def app(self, provider, value, body=BODY, held=None, **kw):
        held = held or "whsec_" + base64.b64encode(b"0123456789abcdef01234567").decode()
        p = core.find_provider(provider)
        headers, url = core.sign(p, core.derive_key(p, held.encode()), body, timestamp="1700000000", id="msg_1", url=kw.get("url"))
        self.held, self.ts = held, b"1700000000"
        value = value(held, headers) if callable(value) else value
        return diag.diagnose(p, request(body, headers, url), secrets(held), app_signature=value)[0]

    def test_middleware(self):
        js = json.dumps(json.loads(BODY), separators=(",", ":"), ensure_ascii=False).encode()  # also turns 12.50 into 12.5
        r = self.app("stripe", lambda s, h: "v1=" + mac(s, b"1700000000." + js).hexdigest())
        self.assertCause(r, "BODY_RESERIALISED", app=True)
        py = json.dumps(json.loads(BODY)).encode()
        self.assertCause(self.app("stripe", lambda s, h: mac(s, b"1700000000." + py).hexdigest()), "BODY_RESERIALISED", app=True)
        srt = json.dumps(json.loads(BODY), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        self.assertCause(self.app("stripe", lambda s, h: mac(s, b"1700000000." + srt).hexdigest()), "BODY_RESERIALISED", app=True)

    def test_js_numbers(self):
        r = self.app("github", lambda s, h: mac(s, b'{"a":1,"b":1000,"c":1e-7}').hexdigest(), body=b'{"a": 1.0, "b": 1e3, "c": 0.0000001}')
        self.assertCause(r, "BODY_RESERIALISED", app=True)

    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed: the JavaScript number rules were not compared with a real engine")
    def test_node_round_trip(self):
        numbers = ["1234567890123456789", "1e21", "123456789012345680000", "1.5e300", "1e-7", "0.000001", "0.00001234", "-0", "-0.0", "1.0", "1e3", "100", "5e-324", "1e999",
                   "-12.50", "9007199254740993", "0.1", "1.7976931348623157e308", "4.35", "1e23", "123456.789e3"]
        bodies = ['{"n": [%s]}' % ", ".join(numbers), '{"id": 1234567890123456789, "x": 1}', '{"a":1,"b":2,"a":3}', '{"b":1,"10":1,"2":[{"1":0,"0":0}],"01":2,"4294967295":3}',
                  '{"u": "\\u00e9\\/ \\u2028", "t": [true, null, {}]}']
        script = "const b=JSON.parse(require('fs').readFileSync(0,'utf8'));process.stdout.write(JSON.stringify(b.map(x=>JSON.stringify(JSON.parse(x)))))"
        out = subprocess.run(["node", "-e", script], input=json.dumps(bodies).encode(), stdout=subprocess.PIPE, check=True, timeout=60).stdout
        for body, js in zip(bodies, json.loads(out.decode("utf-8"))):
            with self.subTest(body[:40]):
                r = self.app("github", lambda s, h: mac(s, js.encode("utf-8")).hexdigest(), body=body.encode())
                self.assertCause(r, "BODY_RESERIALISED", app=True)

    def test_number_layout(self):  # expected text written by hand from the ECMAScript rules, for machines without Node
        for text, want in (("1234567890123456789", "1234567890123456800"), ("1e21", "1e+21"), ("1e20", "100000000000000000000"), ("0.0000001", "1e-7"), ("0.000001", "0.000001"),
                           ("-0", "0"), ("12.50", "12.5"), ("1e999", "null"), ("1.25e-9", "1.25e-9")):
            self.assertEqual(diag._js_number(text), want)

    def test_recipe(self):
        full = b"msg_1.1700000000." + BODY
        raw = lambda s: base64.b64decode(s[6:])
        e = lambda d: base64.b64encode(d.digest()).decode()
        sw = "standard-webhooks"
        for want, value in (
                (["SECRET_ENCODING"], lambda s, h: "v1," + e(mac(s, full))), (["SECRET_ENCODING"], lambda s, h: e(mac(s[6:], full))),
                (["TIMESTAMP_OMITTED"], lambda s, h: e(mac(raw(s), BODY))), (["TEMPLATE_WRONG"], lambda s, h: e(mac(raw(s), b"1700000000." + BODY))),
                (["ENCODING_WRONG"], lambda s, h: mac(raw(s), full).hexdigest()), (["ALGORITHM_WRONG"], lambda s, h: e(mac(raw(s), full, "sha1"))),
                (["TIMESTAMP_CHANGED"], lambda s, h: e(mac(raw(s), b"msg_1.1700000000000." + BODY))), (["BODY_EMPTY"], lambda s, h: e(mac(raw(s), b"msg_1.1700000000."))),
                (["NOT_HMAC"], lambda s, h: base64.b64encode(hashlib.sha256(raw(s) + full).digest()).decode()), (["NOT_HMAC"], lambda s, h: e(mac(full, raw(s)))),
                (["SECRET_ENCODING", "TIMESTAMP_OMITTED"], lambda s, h: e(mac(s, BODY)))):
            r = self.app(sw, value)
            with self.subTest(want):
                self.assertCause(r, *want, app=True)

    def test_right_value_points_at_the_comparison(self):
        r = self.app("github", lambda s, h: mac(s, BODY).hexdigest())
        self.assertIn("comparison is at fault", r["verdict"])

    def test_unexplained(self):
        self.assertIn("matches none", self.app("github", "ab" * 32)["verdict"])
        self.assertIn("not a recognisable digest", self.app("github", "hello")["verdict"])


class Verdicts(Cause):
    """A verdict may not claim more than the evidence shows."""

    def test_twilio_json_with_an_unknown_public_url(self):
        p, q = core.find_provider("twilio"), "?bodySHA256=" + hashlib.sha256(FLAT).hexdigest()
        headers, _ = core.sign(p, KEY.encode(), FLAT, url="https://pub.example.com/api/v2/hook" + q)
        r = diag.diagnose(p, request(FLAT, headers, "https://app.internal/hook" + q), secrets(KEY))[0]
        self.assertEqual(r["matches"], [])
        self.assertNotIn("most likely", r["verdict"])
        self.assertIn("URL that was not tried", r["verdict"])
        self.assertLess(r["verdict"].index("URL"), r["verdict"].index("secret"))

    def test_twilio_json_body_changed(self):
        p, url = core.find_provider("twilio"), "https://example.com/hook"
        headers, signed = core.sign(p, KEY.encode(), FLAT, url=url)
        self.assertCause(diag.diagnose(p, request(FLAT + b" ", headers, signed), secrets(KEY))[0], "BODY_HASH_MISMATCH")

    def test_missing_signed_header(self):
        p = core.find_provider("standard-webhooks")
        key = "whsec_" + base64.b64encode(b"0123456789abcdef01234567").decode()
        headers, _ = core.sign(p, core.derive_key(p, key.encode()), FLAT)
        for name, code in (("webhook-id", "ID_MISSING"), ("webhook-timestamp", "TIMESTAMP_MISSING")):
            r = diag.diagnose(p, request(FLAT, [h for h in headers if h[0] != name]), secrets(key))[0]
            self.assertTrue(r["verdict"].startswith("Cannot be decided: " + name), r["verdict"])
            self.assertIn(code, [f["code"] for f in r["findings"]])

    def test_prefix_missing(self):
        r = diag.diagnose(core.find_provider("github"), request(FLAT, {"X-GitHub-Event": "x", "X-Hub-Signature-256": mac(KEY, FLAT).hexdigest()}), secrets(KEY))[0]
        self.assertCause(r, "SIGNATURE_PREFIX")
        self.assertIn("SIGNATURE_PREFIX", r["verdict"])

    def test_altered_timestamp_is_mentioned(self):
        p = core.find_provider("slack")
        headers, _ = core.sign(p, KEY.encode(), FLAT, timestamp="1700000000")
        r = diag.diagnose(p, request(FLAT, [(k, v.replace("1700000000", "1700000001")) for k, v in headers]), secrets(KEY))[0]
        self.assertIn("X-Slack-Request-Timestamp", r["verdict"])


class Urls(Cause):
    def test_proxy(self):
        form = "Body=hi+there&From=%2B1555&Empty="
        public = "https://hooks.example.com/sms/in?x=1"
        p = core.find_provider("twilio")
        headers, _ = core.sign(p, KEY.encode(), form.encode(), "application/x-www-form-urlencoded", url=public)
        seen = headers + [("Host", "10.0.0.5:8080"), ("X-Forwarded-Host", "hooks.example.com"), ("X-Forwarded-Proto", "https")]
        r = diag.diagnose(p, request(form, seen, "http://10.0.0.5:8080/sms/in?x=1"), secrets(KEY))[0]
        self.assertCause(r, "URL_MISMATCH")
        self.assertIn(public, r["matches"][0]["summary"])
        r = diag.diagnose(p, request(form, headers, "http://10.0.0.5/other"), secrets(KEY), extra_urls=[public])[0]
        self.assertCause(r, "URL_MISMATCH")
        # the app dropped the empty field
        dropped = base64.b64encode(mac(KEY, (public + "Bodyhi thereFrom+1555").encode(), "sha1").digest()).decode()
        r = diag.diagnose(p, request(form, headers, public), secrets(KEY), app_signature=dropped)[0]
        self.assertCause(r, "FORM_REENCODED", app=True)

    def test_square_and_hubspot(self):
        p = core.find_provider("square")
        headers, _ = core.sign(p, KEY.encode(), FLAT, url="https://example.com/hook")
        self.assertCause(diag.diagnose(p, request(FLAT, headers, "https://example.com/hook/"), secrets(KEY))[0], "URL_MISMATCH")
        p, url = core.find_provider("hubspot"), "https://example.com/h?next=%2Fa%3Ab"
        headers, _ = core.sign(p, KEY.encode(), FLAT, url=url)
        ts = core.Headers(headers).get("X-HubSpot-Request-Timestamp")
        self.assertEqual(core.verify(p, request(FLAT, headers, url), secrets(KEY))["signature"], "match")
        raw = base64.b64encode(mac(KEY, b"POST" + url.encode() + FLAT + ts.encode()).digest()).decode()
        self.assertCause(diag.diagnose(p, request(FLAT, headers, url), secrets(KEY), app_signature=raw)[0], "URL_MISMATCH", app=True)

    def test_url_credentials_are_masked(self):
        p = core.find_provider("twilio")
        headers, _ = core.sign(p, KEY.encode(), b"", url="https://user:hunter2@example.com/a/")
        r = diag.diagnose(p, request(b"", headers, "https://user:hunter2@example.com/a"), secrets(KEY))[0]
        self.assertCause(r, "URL_MISMATCH")
        self.assertNotIn("hunter2", json.dumps(r))

    def test_slack_form(self):
        p = core.find_provider("slack")
        form = b"text=a+b%21&empty=&user=U1"
        headers, _ = core.sign(p, KEY.encode(), form, "application/x-www-form-urlencoded", timestamp="1700000000")
        again = urllib.parse.urlencode([("text", "a b!"), ("user", "U1")]).encode()
        app = "v0=" + mac(KEY, b"v0:1700000000:" + again).hexdigest()
        self.assertCause(diag.diagnose(p, request(form, headers), secrets(KEY), app_signature=app)[0], "FORM_REENCODED", app=True)


class HeadersAndLimits(Cause):
    def codes_of(self, result):
        return [f["code"] for f in result["findings"]]

    def test_missing_and_renamed_header(self):
        p = core.find_provider("shopify")
        sig = base64.b64encode(mac(KEY, FLAT).digest()).decode()
        r = diag.diagnose(p, request(FLAT, {"X-Shopify-Hmac": sig}), secrets(KEY))[0]
        self.assertEqual(self.codes(r), ["WRONG_HEADER"])
        self.assertIn("SIGNATURE_HEADER_MISSING", self.codes_of(r))
        r = diag.diagnose(p, request(FLAT, {"HTTP_X_SHOPIFY_HMAC_SHA256": sig}), secrets(KEY))[0]
        self.assertEqual(r["documented_check"]["signature"], "match")
        r = diag.diagnose(p, request(FLAT, {"Accept": "*/*"}), secrets(KEY))[0]
        self.assertIn("Nothing to compare", r["verdict"])

    def test_timestamp_findings(self):
        headers, _ = core.sign(core.find_provider("paddle"), KEY.encode(), FLAT, timestamp="1700000000")
        r = diag.diagnose(core.find_provider("paddle"), request(FLAT, headers), secrets(KEY), received_at=1700000010)[0]
        self.assertEqual(self.codes_of(r), ["TIMESTAMP_SKEW"])
        headers, _ = core.sign(core.find_provider("slack"), KEY.encode(), FLAT)
        r = diag.diagnose(core.find_provider("slack"), request(FLAT, [h for h in headers if "Timestamp" not in h[0]]), secrets(KEY))[0]
        self.assertIn("TIMESTAMP_MISSING", self.codes_of(r))

    def test_hostile_input(self):
        bomb = gzip.compress(b"0" * (core.MAX_BODY + 10))
        for body in (bomb, b"[" * 200000, b'{"a":' * 5000, b'{"n":' + b"9" * 100000 + b"}", b'"\\ud800"', b'{"a":"\\ud800"}', b"\xff\xfe\x00", b"", b'{"a":1e999999,"b":NaN}'):
            start = time.monotonic()
            r, _ = github(b"original", body)
            self.assertEqual(r["matches"], [], body[:20])
            self.assertLess(time.monotonic() - start, 40)

    def test_large_body_says_when_it_stopped(self):
        big = json.dumps({"items": ["x" * 50] * 60000}).encode()  # about 3 MB
        r, _ = github(big, big + b"\n")
        self.assertEqual(self.codes(r), ["BODY_TRAILING_NEWLINE"])
        r, _ = github(b"original", big)
        self.assertEqual(r["matches"], [])


class Cli(Case):
    def test_write_body(self):
        pretty = json.dumps(json.loads(FLAT), indent=2, ensure_ascii=False).encode()
        self.write("b", FLAT)
        self.write("h", "X-GitHub-Event: push\nX-Hub-Signature-256: sha256=" + mac(KEY, pretty).hexdigest())
        args = ["diagnose", "--body", "b", "--headers", "h", "--secret-env", "HOOK_KEY", "--write-body", "fixed"]
        out = self.cli(*args, env={"HOOK_KEY": KEY}, code=1)
        self.assertIn("BODY_RESERIALISED", out)
        with open(self.path("fixed"), "rb") as f:
            self.assertEqual(f.read(), pretty)
        with open(self.path("b"), "rb") as f:
            self.assertEqual(f.read(), FLAT)
        self.cli(*args, env={"HOOK_KEY": KEY}, code=2)  # never overwrites

    def test_write_body_says_why_nothing_was_written(self):
        self.write("b", b'{"a": 1}')
        self.write("h", "X-GitHub-Event: push\nX-Hub-Signature-256: sha256=" + mac(KEY, b'{"a": 1}').hexdigest())
        self.write("computed", mac(KEY, b'{"a":1}').hexdigest())
        args = ["diagnose", "--body", "b", "--headers", "h", "--secret-env", "HOOK_KEY", "--write-body", "fixed"]
        out = self.cli(*args, "--app-signature-file", "computed", env={"HOOK_KEY": KEY}, code=1)
        self.assertIn("The captured body is the one that was signed. The app changed its own copy", out)
        out = self.cli(*args, "--app-signature-env", "COMPUTED_SIG", env={"HOOK_KEY": KEY, "COMPUTED_SIG": mac(KEY, b'{"a":1}').hexdigest()}, code=1)
        self.assertIn("BODY_RESERIALISED", out)
        self.assertIn("No cause was found", self.cli(*args, env={"HOOK_KEY": "other"}, code=3))
        self.assertIn("not in the body", self.cli(*args, env={"HOOK_KEY": KEY + " "}, code=1))

    def test_quotes_in_env_file(self):
        self.write("b", FLAT)
        self.write(".env", 'HOOK_KEY="%s"\n' % KEY)
        self.write("h", "X-GitHub-Event: push\nX-Hub-Signature-256: sha256=" + mac(KEY, FLAT).hexdigest())
        self.write("computed", mac('"%s"' % KEY, FLAT).hexdigest())  # the app was given the quote marks too
        out = self.cli("diagnose", "--body", "b", "--headers", "h", "--secret-env", "HOOK_KEY", "--env-file", ".env", "--app-signature-file", "computed", code=1)
        self.assertIn("SECRET_QUOTES", out)
        self.assertNotIn(KEY, out)


if __name__ == "__main__":
    unittest.main()
