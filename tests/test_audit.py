"""Correct handlers must be clean, and each planted mistake must be found on its own line."""
import json
import time
import unittest

from helper import Case

import whs_audit

GOOD = {
    "express.js": """
const express = require('express'); const crypto = require('crypto');
const app = express();
// never use expected === signature or JSON.stringify(req.body) here
app.post('/webhooks/github', express.raw({ type: '*/*' }), async (req, res) => {
  const expected = crypto.createHmac('sha256', process.env.GITHUB_SECRET).update(req.body).digest();
  const given = Buffer.from((req.get('X-Hub-Signature-256') || '').slice(7), 'hex');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return res.sendStatus(401);
  await saveOnce(req.get('X-GitHub-Delivery'), req.body);
  res.sendStatus(200);
});
app.use(express.json());
""",
    "app/api/webhook/route.ts": """
export async function POST(req: Request) {
  const body = await req.text();
  const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);
  if (event.type === 'invoice.paid') await db.insert(events).values({ id: event.id }).onConflictDoNothing();
  return Response.json({ received: true });
}
""",
    "slack.py": '''
import hashlib, hmac, os, time
from flask import Flask, request
app = Flask(__name__)

@app.post("/webhooks/slack")
def slack():
    """Do not write expected == signature."""
    body = request.get_data()
    ts = request.headers.get("X-Slack-Request-Timestamp", "0")
    if abs(time.time() - int(ts)) > 300:
        return "", 401
    expected = "v0=" + hmac.new(os.environ["SLACK_SIGNING_SECRET"].encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Slack-Signature", "")):
        return "", 401
    if already_processed(request.form["trigger_id"]):
        return "", 200
    return "", 200
''',
    "hook.go": """package main
func hook(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), given(r.Header.Get("X-Hub-Signature-256"))) { w.WriteHeader(401); return }
	if seen(r.Header.Get("X-GitHub-Delivery")) { return }
}
""",
    "hooks_controller.rb": """
class HooksController < ApplicationController
  def shopify
    body = request.raw_post
    digest = Base64.strict_encode64(OpenSSL::HMAC.digest('sha256', ENV.fetch('SHOPIFY_SECRET'), body))
    return head(401) unless ActiveSupport::SecurityUtils.secure_compare(digest, request.headers['X-Shopify-Hmac-Sha256'].to_s)
    Event.find_or_create_by!(webhook_id: request.headers['X-Shopify-Webhook-Id'])
  end
end
""",
    "hook.php": """<?php
$body = file_get_contents('php://input');
$expected = 'sha256=' . hash_hmac('sha256', $body, getenv('GITHUB_SECRET'));
if (!hash_equals($expected, $_SERVER['HTTP_X_HUB_SIGNATURE_256'] ?? '')) { http_response_code(401); exit; }
if (processed_event($_SERVER['HTTP_X_GITHUB_DELIVERY'])) { exit; }
""",
}

BAD = [
    ("WHA01", "a.js", "const expected = crypto.createHmac('sha256', s).update(req.rawBody).digest('hex');\nif (expected !== req.get('X-Hub-Signature')) {} // here"),
    ("WHA01", "a.py", "expected = hmac.new(key, body, 'sha256').hexdigest()\nif expected == request.headers['X-Hub-Signature-256']: pass  # here"),
    ("WHA01", "a.go", 'mac := hmac.New(sha256.New, key)\nif bytes.Equal(mac.Sum(nil), signature) {} // here\n// \nvar h = "X-Hub-Signature-256"'),
    ("WHA01", "a.php", "<?php $calculated = hash_hmac('sha256', $body, $k);\nif ($calculated === $_SERVER['HTTP_X_HUB_SIGNATURE_256']) {} // here"),
    ("WHA01", "a.rb", "digest = OpenSSL::HMAC.hexdigest('sha256', key, request.raw_post)\nhead 401 if digest != request.headers['X-Shopify-Hmac-Sha256'] # here"),
    ("WHA02", "a.js", "const sig = req.get('x-zm-signature');\nconst h = crypto.createHmac('sha256', k).update(JSON.stringify(req.body)); // here"),
    ("WHA02", "a.py", "sig = headers['Linear-Signature']\nh = hmac.new(key, json.dumps(payload).encode(), 'sha256') # here"),
    ("WHA02", "a.php", "<?php $s = $_SERVER['HTTP_X_SIGNATURE'];\n$h = hash_hmac('sha256', json_encode($request->all()), $k); // here"),
    ("WHA03", "a.js", "const app = express();\napp.use(express.json()); // here\napp.post('/webhook', (req, res) => stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], s));"),
    ("WHA03", "pages/api/webhook.ts", "export default async (req, res) => stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], s) // here"),
    ("WHA03", "a.py", "async def hook(request):\n    data = await request.json()  # here\n    hmac.new(key, data, 'sha256'); request.headers['X-Signature']"),
    ("WHA04", "a.py", "import hmac\nts = request.headers['X-Slack-Request-Timestamp']  # here\nhmac.new(key, ts, 'sha256')"),
    ("WHA05", "a.js", "\napp.post('/webhook', (req) => crypto.createHmac('sha256', k).update(req.rawBody)); // here"),
    ("WHA06", "a.js", "\nrouter.post('/webhooks/billing', (req, res) => { pay(req.body); res.end(); }); // here"),
    ("WHA07", "a.js", "app.post('/webhook', h);\nconst key = process.env.WEBHOOK_SECRET || ''; // here"),
    ("WHA07", "a.py", "path('webhook', view)\nkey = os.environ.get('STRIPE_WEBHOOK_SECRET', 'dev')  # here"),
    ("WHA08", "a.js", "app.post('/webhook', h);\nconst key = 'whsec_" + "Ab1" * 10 + "'; // here"),
    ("WHA09", "a.py", "h = hmac.new(k, b, 'sha256'); request.headers['X-Hub-Signature-256']\nprint('bad signature', expected_sig)  # here"),
    ("WHA10", "a.js", "const sig = req.get('X-Hub-Signature-256');\nif (!crypto.timingSafeEqual(a, b)) {} // here"),
    ("WHA11", "a.py", "from django.http import HttpResponse\ndef hook(request):  # here\n    s = request.headers['Stripe-Signature']"),
]


class Audit(Case):
    def test_correct_handlers_are_clean(self):
        for name, src in GOOD.items():
            self.write("good/" + name, src)
        r = whs_audit.audit(self.path("good"))
        self.assertEqual(r["findings"], [])
        self.assertEqual(sorted(r["webhook_files"]), sorted(GOOD))

    def test_each_mistake_is_found_on_its_line(self):
        for i, (code, name, src) in enumerate(BAD):
            self.write("%d/%s" % (i, name), src)
            with self.subTest(code, file=name):
                want = next(n for n, line in enumerate(src.split("\n"), 1) if "here" in line)
                found = [f["location"] for f in whs_audit.audit(self.path(str(i)))["findings"] if f["code"] == code]
                self.assertEqual(found, ["%s:%d" % (name, want)])

    def test_unrelated_code_is_ignored(self):
        self.write("x/a.js", "app.post('/login', (req, res) => { if (hash === expected) {} });")
        self.write("x/b.py", "digest = hmac.new(k, b, 'sha256').hexdigest()\nif digest == other: pass")
        self.write("x/node_modules/c.js", BAD[0][2])
        self.write("x/tests/d.js", BAD[0][2])
        r = whs_audit.audit(self.path("x"))
        self.assertEqual((r["webhook_files"], r["findings"], r["scanned"]), ([], [], 2))
        self.assertEqual(whs_audit.audit(self.path("x"), include_tests=True)["scanned"], 3)

    def test_cli_exit_codes(self):
        self.write("bad/a.js", BAD[-4][2])
        self.write("ok/express.js", GOOD["express.js"])
        self.write("none/a.js", "let x = 1")
        self.assertNotIn("Ab1Ab1", self.cli("audit", "bad", code=1))
        self.cli("audit", "ok")
        self.assertIn("nothing was checked", self.cli("audit", "none", code=3))
        self.cli("audit", "absent", code=2)

    def test_comment_blanking_keeps_lines_and_strings(self):
        src = "a = 'x // y' /* z\n */ // c\nb = `q /* w */`"
        out = whs_audit.blank_comments(src, "js")
        self.assertEqual([x.rstrip() for x in out.split("\n")], ["a = 'x // y'", "", "b = `q /* w */`"])

    def test_plainly_wrong_handlers(self):
        go = """func hook(w http.ResponseWriter, r *http.Request) {
	b, _ := json.Marshal(event) // parsed
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	if r.Header.Get("X-Hub-Signature-256") != "sha256="+hex.EncodeToString(mac.Sum(nil)) { return } // compared
}"""
        laravel = """<?php
$computed = hash_hmac('sha256', $request->getContent(), config('x.secret'));
if ($request->header('X-Hub-Signature-256') !== 'sha256='.$computed) { return response('', 401); } // compared"""
        php = """<?php
$sig = hash_hmac('sha256', $payload, $secret);
if ($_SERVER['HTTP_X_HUB_SIGNATURE_256'] === "sha256=$sig") { deploy(); } // compared"""
        js = """const signature = req.headers['x-hub-signature-256'];
const valid = crypto.createHmac('sha256', S).update(req.body).digest('hex');
if (signature.replace('sha256=','') === valid) go(); // compared"""
        chain = """const theirs = req.get('x-shopify-hmac-sha256');
const ours = crypto
  .createHmac('sha256', S)
  .update(req.rawBody)
  .digest('base64');
if (ours === theirs) go(); // compared"""
        model = """def hook(event: Event, x_hub_signature_256: str = Header()):
    expected = hmac.new(S, event.model_dump_json().encode(), 'sha256').hexdigest()  # parsed
    return hmac.compare_digest(expected, x_hub_signature_256)"""
        short = """app.post('/webhook', (q, r) => {
  const mine = crypto.createHmac('sha256', S).update(t + '.' + JSON.stringify(q.body)).digest(); // parsed
  crypto.timingSafeEqual(mine, Buffer.from(q.headers['stripe-signature'])); });"""
        for i, (name, src) in enumerate((("a.js", short), ("a.go", go), ("a.php", laravel), ("a.php", php), ("a.js", js), ("a.js", chain), ("a.py", model))):
            self.write("w%d/%s" % (i, name), src)
            found = {(f["code"], f["location"]) for f in whs_audit.audit(self.path("w%d" % i))["findings"]}
            for code, mark in (("WHA01", "compared"), ("WHA02", "parsed")):
                want = {(code, "%s:%d" % (name, n)) for n, line in enumerate(src.split("\n"), 1) if mark in line}
                with self.subTest(name, i=i, code=code):
                    self.assertEqual({x for x in found if x[0] == code}, want)

    def test_look_alikes_are_not_reported(self):
        self.write("l/a.js", """const ts = req.get('x-slack-request-timestamp');
if (Math.abs(dayjs().unix() - ts) > 300) return;
const mac = crypto.createHmac('sha256', S).update(ts).digest();
if (got.length !== mac.length || !crypto.timingSafeEqual(got, mac)) return;
const rest = entries.filter(([key]) => key !== 'hmac' && key !== 'signature');""")
        self.write("l/b.py", """mac = hmac.new(K, request.get_data(), "sha256").hexdigest()
ok = hmac.compare_digest("sha256=" + mac, request.headers["X-Hub-Signature-256"])
if p["commit"]["hash"] == expected_hash: deploy()
mac = network_card(host)
if mac == other: pass""")
        self.write("l/c.go", """func a() {
	field, want, ok := strings.Cut(m, "=")
	got, found := lookup(doc, field)
	if !ok || !found || got != want { return }
}
func b() {
	want := hex.EncodeToString(hmac.New(sha256.New, key).Sum(nil))
	return hmac.Equal([]byte(want), []byte(r.Header.Get("X-Hub-Signature-256")))
}""")
        self.assertEqual(whs_audit.audit(self.path("l"))["findings"], [])

    def test_look_alikes_as_single_files(self):
        tail = "\nconst got = Buffer.from(req.get('stripe-signature')), mac = crypto.createHmac('sha256', S).update(raw).digest();\nif (!crypto.timingSafeEqual(got, mac)) return;"
        for name, src in (("day.js", "if (Math.abs(dayjs().unix() - t) > 300) return;" + tail), ("day2.js", "if (dayjs().diff(dayjs.unix(t), 'second') > 300) return;" + tail),
                          ("commit.py", """mac = hmac.new(K, request.get_data(), "sha256").hexdigest()
if not hmac.compare_digest("sha256=" + mac, request.headers["X-Hub-Signature-256"]): abort(401)
if commit["hash"] == expected_hash: deploy()""")):
            self.write("one/" + name, src)
            for path in ("one/" + name, "one"):
                with self.subTest(path):
                    found = json.loads(self.cli("audit", path, "--json", code=None))["findings"]
                    self.assertEqual([f["code"] for f in found if f["code"] in ("WHA01", "WHA04")], [])

    def test_time_is_linear(self):
        head = "const c = crypto.createHmac;\nconst h = 'x-hub-signature-256';\n"
        blob = "QUJD+/" * 170000  # about 1 MB
        for name, src in (("string.js", head + 'const b = "%s";\n' % blob), ("bare.js", head + blob), ("spaces.js", head + "app.post(" + " " * 1000000),
                          ("equals.js", head + "a=" * 500000), ("parens.js", head + "(" * 1000000), ("lines.js", head + "a = b == c;\n" * 20000)):
            path = self.write("big/" + name, src[:1024 * 1024])
            start = time.monotonic()
            r = whs_audit.audit(path)
            with self.subTest(name):
                self.assertEqual(r["scanned"], 1)
                self.assertLess(time.monotonic() - start, 30)
        self.write("after/a.js", head + 'const b = "%s";\n' % blob[:900000] + BAD[0][2])
        self.assertIn("WHA01", [f["code"] for f in whs_audit.audit(self.path("after"))["findings"]])

if __name__ == "__main__":
    unittest.main()
