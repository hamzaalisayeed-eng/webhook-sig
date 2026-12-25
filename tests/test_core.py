"""Verification against published and independently computed signatures, input parsing, and secret handling."""
import base64
import json
import time
import unittest

from helper import Case, core, request, secrets, vectors


class Vectors(unittest.TestCase):
    def test_every_vector_verifies(self):
        for v in vectors():
            with self.subTest(v["provider"], origin=v["origin"]):
                p = core.find_provider(v["provider"])
                req = request(v["body"], v["headers"], v["url"], v["method"])
                self.assertEqual(core.verify(p, req, secrets(v["secret"]))["signature"], "match")
                changed = request(v["body"] + " ", v["headers"], v["url"], v["method"])
                self.assertEqual(core.verify(p, changed, secrets(v["secret"]))["signature"], "mismatch")
                self.assertEqual(core.verify(p, req, secrets(v["secret"][:-4] + "AAAA"))["signature"], "mismatch")

    def test_every_provider_has_a_vector(self):
        self.assertEqual({p["id"] for p in core.load_providers()}, {v["provider"] for v in vectors()})

    def test_sign_reproduces_the_vectors(self):
        for v in vectors():
            p = core.find_provider(v["provider"])
            req = request(v["body"], v["headers"], v["url"])
            sig = core.parse_signature(p, req.headers)
            if v["headers"].get("X-Twilio-Signature") in ("kvajT1Ptam85bY51eRf/AJRuM3w=", "0ZXoZLH/DfblKGATFgpif+LLRf4="):
                continue  # published variants with an explicit port, accepted but not produced
            headers, _ = core.sign(p, core.derive_key(p, v["secret"].encode()), req.body, req.headers.get("Content-Type") or "application/json",
                                   sig["timestamp"], sig["id"], v["url"])
            made = core.parse_signature(p, core.Headers(headers))
            with self.subTest(v["provider"]):
                self.assertIn(made["signatures"][0], sig["signatures"])

    def test_detection(self):
        for v in vectors():
            found = core.detect_providers(core.Headers(v["headers"].items()))
            with self.subTest(v["provider"]):
                self.assertIn(v["provider"], [p["id"] for p in found])
                self.assertEqual(len({core.scheme(p) for p in found}), 1)

    def test_twilio_shared_key_sha256(self):
        import hashlib
        import hmac
        url = "https://example.com/x"
        sig = base64.b64encode(hmac.new(b"k", (url + "a1b2").encode(), hashlib.sha256).digest()).decode()
        h = {"Content-Type": "application/x-www-form-urlencoded", "X-Twilio-Signature": sig}
        p = core.find_provider("twilio")
        self.assertEqual(core.verify(p, request("b=2&a=1", h, url), secrets("k"))["signature"], "mismatch")
        h["X-Twilio-Webhooks-Signature-Settings"] = "key=abc,algorithm=HMAC_SHA256"
        self.assertEqual(core.verify(p, request("b=2&a=1", h, url), secrets("k"))["signature"], "match")
        h["X-Twilio-Webhooks-Signature-Settings"] = "algorithm=HMAC_SHA512"
        self.assertEqual(core.verify(p, request("b=2&a=1", h, url), secrets("k"))["signature"], "unsupported")

    def test_twilio_json_body_is_really_checked(self):
        v = next(x for x in vectors() if "bodySHA256" in (x["url"] or ""))
        r = core.verify(core.find_provider("twilio"), request('{"other": 1}', v["headers"], v["url"]), secrets(v["secret"]))
        self.assertEqual(r["signature"], "mismatch")
        self.assertIn("bodySHA256", r["problems"][0])

    def test_rotation_accepts_any_signature_and_asymmetric_is_not_a_pass(self):
        v = next(x for x in vectors() if x["provider"] == "standard-webhooks")
        p = core.find_provider("standard-webhooks")
        h = dict(v["headers"])
        h["webhook-signature"] = "v1," + base64.b64encode(b"\0" * 32).decode() + " " + h["webhook-signature"] + " v2a,AAAA"
        self.assertEqual(core.verify(p, request(v["body"], h), secrets(v["secret"]))["signature"], "match")
        h["webhook-signature"] = "v2a,AAAA"
        self.assertEqual(core.verify(p, request(v["body"], h), secrets(v["secret"]))["signature"], "unsupported")

    def test_timestamp(self):
        p, now = core.find_provider("paddle"), 1700000000
        v = next(x for x in vectors() if x["provider"] == "paddle")
        req = request(v["body"], v["headers"])
        for at, want in ((None, "not_judged"), (now + 4, "fresh"), (now + 6, "stale"), (now - 6, "future")):
            self.assertEqual(core.verify(p, req, secrets(v["secret"]), at)["timestamp"]["status"], want)
        v = next(x for x in vectors() if x["provider"] == "linear")
        r = core.verify(core.find_provider("linear"), request(v["body"], v["headers"]), secrets(v["secret"]), now + 61)
        self.assertEqual((r["signature"], r["timestamp"]["status"]), ("match", "stale"))


class Inputs(Case):
    def test_header_formats(self):
        for data in (b"POST /hook HTTP/1.1\r\nX-A: 1\r\nx-b:two: 2\r\n", b"< X-A: 1\n< x-b: two: 2\n", "\ufeffX-A: 1\nx-b: two: 2\n".encode("utf-16-le"),
                     b'{"headers": {"X-A": "1", "x-b": ["two: 2"]}}', b'[["X-A", "1"], {"name": "X-B", "value": "two: 2"}]', b"HTTP_X_A: 1\nHTTP_X_B: two: 2"):
            h, method, _ = core.parse_headers(data)
            self.assertEqual((h.get("x-a"), h.get("X-B")), ("1", "two: 2"), data)
        self.assertEqual(core.parse_headers(b"PUT /x HTTP/1.1\nA: 1")[1], "PUT")
        for bad in (b"no colon here", b'{"a": ', b"[1, 2]"):
            with self.assertRaises(core.InputError):
                core.parse_headers(bad)

    def test_raw_request_keeps_the_body_exact(self):
        r = core.load_request(request_path=self.write("r.http", b"POST /x HTTP/1.1\r\nA: 1\r\n\r\n{\"a\":1}\r\n\r\nz\n"))
        self.assertEqual(r.body, b'{"a":1}\r\n\r\nz\n')

    def test_env_file(self):
        path = self.write(".env", "# c\nexport A='x y'\nB=\"q\" # note\nC=plain # note\nD=a#b\nE = sp \n")
        self.assertEqual(core.parse_env_file(path), {"A": "x y", "B": "q", "C": "plain", "D": "a#b", "E": "sp"})

    def test_custom_spec(self):
        good = {"signature_headers": ["X-Sig"], "signed": "{timestamp}|{body}", "timestamp_header": "X-Time", "algorithm": "sha512"}
        p = core.check_spec(good)
        headers, _ = core.sign(p, b"k", b"body")
        self.assertEqual(core.verify(p, request("body", headers), secrets("k"), time.time())["signature"], "match")
        for change in ({"signed": "{nope}{body}"}, {"signed": "x"}, {"timestamp_header": None}, {"algorithm": "md5"}, {"typo": 1}, {"signature_headers": []},
                       {"format": {"type": "list"}}, {"format": {"type": "list", "separator": "", "prefix": ""}}, {"signed": "{id}{body}"}):
            with self.assertRaises(core.InputError, msg=str(change)):
                core.check_spec(dict(good, **change))


class Secrets(Case):
    SECRET = "whsec_" + "Zz9" * 10

    def files(self):
        headers, _ = core.sign(core.find_provider("stripe"), self.SECRET.encode(), b'{"id":"evt_1"}')
        self.write("b", '{"id":"evt_1"}')
        self.write("h", "".join("%s: %s\n" % x for x in headers))
        return ["--body", "b", "--headers", "h"]

    def test_secret_never_appears(self):
        args, env = self.files(), {"HOOK_SECRET": self.SECRET + "\n", "OTHER_SECRET": "something-else"}
        self.write("target", "0" * 64)
        self.write("pasted", self.SECRET)
        seen = []
        for cmd in (["verify"], ["diagnose"], ["diagnose", "--app-signature-file", "target"]):
            for js in ([], ["--json"]):
                self.cli(*cmd, *args, *js, "--secret-env", "OTHER_SECRET", "--secret-env", "HOOK_SECRET", env=env, code=None)
                seen.append(self.out + self.err)
        self.cli("sign", "--provider", "stripe", "--body", "b", "--secret-env", "HOOK_SECRET", env=env)
        seen.append(self.out + self.err)
        # pasted where a name belongs, or as an unknown option
        for bad in (["--secret-env", self.SECRET], ["--secret", self.SECRET], ["--secret-env", "HOOK_SECRET", self.SECRET],
                    ["--secret-file", self.SECRET], ["--secret-env", "HOOK_SECRET", "--provider", self.SECRET], ["--secret-env", "HOOK_SECRET", "--spec", self.SECRET],
                    ["--secret-env", "HOOK_SECRET", "--env-file", self.SECRET], ["--secret-env", "HOOK_SECRET", "--headers", "pasted"],
                    ["--secret-env", "HOOK_SECRET", "--body", self.SECRET], ["--secret-env", "HOOK_SECRET", "--app-signature", self.SECRET]):
            self.cli("verify", *args, *bad, code=2, env=env)
            self.assertNotIn(self.SECRET[:10], self.out + self.err)
            seen.append(self.out + self.err)
        for text in seen:
            self.assertNotIn(self.SECRET, text)
            self.assertNotIn("something-else", text)
        self.assertNotIn(self.SECRET, repr(core.Secret("x", self.SECRET.encode())))

    def test_secret_file_with_final_newline(self):
        for ending in ("", "\n", "\r\n"):
            self.write("s", self.SECRET + ending)
            self.cli("verify", *self.files(), "--secret-file", "s", "--received-at", "now")
        self.write("s", ("\ufeff" + self.SECRET + "\r\n").encode("utf-16-le"))  # PowerShell 5.1 redirect
        self.cli("verify", *self.files(), "--secret-file", "s", "--received-at", "now")

    def test_exit_codes(self):
        args, env = self.files(), {"HOOK_SECRET": self.SECRET, "BAD_SECRET": "x", "EMPTY_SECRET": " "}
        self.assertEqual(self.cli_json("verify", *args, "--secret-env", "HOOK_SECRET", "--received-at", "now", env=env)["timestamp"]["status"], "fresh")
        self.cli("verify", *args, "--secret-env", "HOOK_SECRET", "--received-at", "1", env=env, code=1)
        self.cli("verify", *args, "--secret-env", "BAD_SECRET", env=env, code=1)
        self.cli("verify", *args, "--secret-env", "EMPTY_SECRET", env=env, code=2)
        self.cli("verify", *args, "--secret-env", "UNSET_SECRET_NAME", code=2)
        self.assertIn("UNSET_SECRET_NAME", self.err)
        self.cli("verify", *args, code=2)
        self.cli("verify", *args, "--secret-env", "HOOK_SECRET", env=env, code=3)  # age not judged: not a pass
        self.assertIn("NOT JUDGED", self.out)
        self.cli("diagnose", *args, "--secret-env", "HOOK_SECRET", env=env, code=3)
        self.cli("diagnose", *args, "--secret-env", "HOOK_SECRET", "--received-at", "now", env=env)
        self.cli("diagnose", *args, "--secret-env", "BAD_SECRET", env=env, code=3)
        self.cli("verify", "--body", "missing", "--headers", "h", "--secret-env", "HOOK_SECRET", env=env, code=2)

    def test_sign_does_not_overwrite(self):
        self.files()
        env = {"HOOK_SECRET": self.SECRET}
        cmd = ["sign", "--provider", "stripe", "--body", "b", "--secret-env", "HOOK_SECRET", "--out", "new"]
        self.cli(*cmd, env=env)
        self.cli(*cmd, env=env, code=2)
        self.cli(*cmd, "--force", env=env)
        self.cli("verify", "--body", "b", "--headers", "new", "--secret-env", "HOOK_SECRET", "--received-at", "now", env=env)

    def test_bad_values_give_a_message_and_no_traceback(self):
        args, env = self.files(), {"HOOK_SECRET": self.SECRET}
        send = ["--provider", "stripe", "--body", "b", "--secret-env", "HOOK_SECRET"]
        local = ["--target", "http://127.0.0.1:1/"]
        for cmd in (["verify", *args, "--secret-env", "HOOK_SECRET", "--url", "http://[bad"], ["diagnose", *args, "--secret-env", "HOOK_SECRET", "--also-url", "http://[bad"],
                    ["replay", *send, "--target", "http://[::1"], ["replay", *send, "--target", "http://127.0.0.1:1/\u00e9"], ["replay", *send, *local, "--timeout", "-1"],
                    ["replay", *send, *local, "--timeout", "nan"], ["replay", *send, *local, "--content-type", "a\u4e16"], ["replay", *send, *local, "--content-type", "a\nX: 1"],
                    ["replay", *send, *local, "--method", "GET /"], ["sign", *send, "--content-type", "a\nX: 1"], ["sign", *send, "--id", "x"],
                    ["sign", "--provider", "github", *send[2:], "--timestamp", "1"], ["sign", "--provider", "linear", *send[2:], "--timestamp", "1"]):
            self.cli(*cmd, env=env, code=2)
            with self.subTest(cmd[-2:]):
                self.assertTrue(self.err.startswith("error: "), self.err[:200])
        self.cli("sign", "--provider", "slack", *send[2:], "--timestamp", "1700000000", env=env)
        self.assertIn("1700000000", self.out)

    def test_documentation_links_and_gaps(self):
        self.assertIn("#verify-manually", core.find_provider("stripe")["doc"])
        self.assertIn("docs.dropboxapi.com", core.find_provider("dropbox")["doc"])
        for name, what in (("zendesk", "timestamp format"), ("zoom", "unit")):
            self.assertRegex(" ".join(core.find_provider(name)["notes"]), "Not stated in the docs: the [^.]*" + what)

    def test_unusual_header_values(self):
        self.write("h2", "Content-Length: \u00b2\nX-GitHub-Event: x\nX-Hub-Signature-256: sha256=00\nX-Forwarded-Host: [bad\n".encode("latin-1"))
        self.cli("diagnose", *self.files()[:2], "--headers", "h2", "--secret-env", "HOOK_SECRET", env={"HOOK_SECRET": self.SECRET}, code=3)
        self.cli("diagnose", *self.files()[:2], "--headers", "h2", "--provider", "square", "--url", "http://x/", "--secret-env", "HOOK_SECRET", env={"HOOK_SECRET": self.SECRET}, code=None)
        self.assertNotIn("Traceback", self.err)

    def test_tips_once_on_stderr(self):
        import os
        env = {"LOCALAPPDATA": self.dir, "XDG_CACHE_HOME": self.dir, "WHSIG_NO_TIPS": "", "CI": ""}
        json.loads(self.cli("providers", "--json", env=env))
        self.assertIn("shown once", self.err)
        self.cli("providers", env=env)
        self.assertEqual(self.err, "")
        self.assertTrue(os.path.exists(self.path("webhook-sig/tips-shown")))


if __name__ == "__main__":
    unittest.main()
