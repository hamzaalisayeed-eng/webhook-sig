# webhook-sig

A Claude Code skill for the error `webhook signature verification failed`. It tells you why.

A signature that does not match gives no hint: one extra newline and a completely wrong secret look the same. So people
re-copy the secret, rearrange middleware and hope. webhook-sig takes the real request and tries the known mistakes on it, one
by one and in pairs, until one reproduces the signature exactly. Then it names that mistake and the fix.

```
VERDICT: Cause found in the app: BODY_RESERIALISED.

app's value: The app's value is reproduced exactly by using: the same JSON written compact, as JSON.stringify
writes it; after parsing into ordinary JavaScript values, which changes numbers, repeated keys or key order.
  secret: env:STRIPE_WEBHOOK_SECRET
  captured body 156 bytes, hashed body 128 bytes, first difference at byte 1
  [BODY_RESERIALISED] Something parsed the JSON and wrote it out again. The data is equal but the bytes are not.
    fix: Verify against the raw request bytes, before any JSON middleware.
```

| Command | What it does |
|---|---|
| `verify` | Checks a captured request exactly as the provider documents it |
| `diagnose` | On a mismatch, finds the mistake that explains it, or says what was ruled out |
| `replay` | Sends good and bad signed requests to your local endpoint and checks that it rejects the bad ones |
| `sign` | Makes signed headers for test fixtures, with your own test secret |
| `capture` | Records a request on localhost byte for byte |
| `audit` | Scans handler code for common mistakes (heuristic) |
| `providers` | Lists the built-in recipes, each with the documentation page it was checked against |

Python 3.9+, standard library only. No account, no service, no telemetry. The only network traffic is `replay` and `capture`,
and both stay on your machine.

## What it can recognise

- **Body:** re-serialised JSON (compact, spaced, indented, sorted keys, escaped slashes, unicode or HTML characters, reformatted
  numbers, dropped repeated keys), final newline, CRLF, byte order mark, wrong charset, gzip, base64, double-stringified, chunk framing, re-encoded forms, empty body
- **Secret:** whitespace, quotes, `NAME=value` pasted whole, `whsec_` decoded or not, and the wrong one of several you hold
- **Recipe:** timestamp left out or converted, parts in the wrong order, wrong algorithm, hex instead of base64, plain hash instead of
  HMAC, wrong header, and the URL behind a proxy for Twilio, Square and HubSpot

It uses the secrets you supply and a fixed, short list of ways to misread each one. It does not search for unknown secrets.

**Built-in providers:** Stripe, GitHub, Slack, Shopify, Standard Webhooks, Svix, GitLab, Twilio, Square, Paddle Billing, HubSpot v3, Meta
(WhatsApp, Messenger, Instagram), Bitbucket Cloud, Zoom, Linear, Razorpay, Typeform, Vercel, Dropbox, Lemon Squeezy, PagerDuty v3,
Sentry, Zendesk. Any other HMAC scheme can be described in a
[small JSON file](skills/webhook-sig/references/providers.md).

## Install

```bash
npx skills add hamzaalisayeed-eng/webhook-sig
```

Or as a plugin, inside Claude Code:

```
/plugin marketplace add hamzaalisayeed-eng/webhook-sig
/plugin install webhook-sig@webhook-sig
```

Or copy `skills/webhook-sig` into `~/.claude/skills/` (all projects) or `.claude/skills/` (one project).

## Quick start

Ask Claude something like:

- "Stripe webhooks fail with *No signatures found matching the expected signature*. Find out why."
- "Test that my GitHub webhook endpoint on port 3000 rejects forged and replayed requests."

Or run the script yourself, from the `scripts` folder of the skill:

```bash
# 1. record a request: point your tunnel or `stripe listen --forward-to` at port 8788
python whsig.py capture --port 8788 --out caps

# 2. ask why it fails
python whsig.py diagnose --body caps/capture-001.body --headers caps/capture-001.headers \
  --env-file .env --secret-env STRIPE_WEBHOOK_SECRET

# 3. after the fix, test the endpoint
python whsig.py replay --provider stripe --target http://127.0.0.1:3000/webhooks/stripe \
  --body event.json --env-file .env --secret-env STRIPE_WEBHOOK_SECRET
```

Without `--effect-url` or `--effect-file` the duplicate case stays `unknown`, and `replay` exits with 3 even if nothing failed.

The first request carries your body unchanged. The later ones need an event id of their own, so `replay` changes the end of the id,
keeping its length, prefix and alphabet (a UUID stays a UUID), and prints which field it changed.

Use `python3` on macOS and Linux if `python` is not found.

## Best practices

**Use it when** a signature check fails and the reason is not obvious, when you write or review a webhook handler, or when you want
tests for one. **Skip it when** the request never arrives (that is a tunnel, DNS or firewall problem), or for public-key
signatures.

### Prompts that work well

- "Our Twilio webhook returns 403 behind nginx but works locally. The capture is in `caps/`, and the token is `TWILIO_AUTH_TOKEN` in `.env`."
- "The captured request verifies but my app says it does not. It logged its computed signature to `computed.txt`. What is it doing wrong?"
- "We have three Stripe secrets in `.env` and I do not know which belongs to this endpoint. Check them against this request."
- "Review our webhook handlers, then prove the findings with replay against the dev server."

### Habits that give good results

1. **Capture bytes, not text.** Copying a JSON body out of a dashboard or log changes it. Use `capture`, or have the app write the
   raw body in binary mode.
2. **Let the app log what it computed**, once, for the failing request. With `--app-signature-file` the tool can work backwards from
   it. Remove the log line afterwards: that value is a valid signature.
3. **List all the secrets you hold**, the app's own first. Mixing up test and live, or CLI and dashboard, is very common.
4. **Give secrets by name or file**, never in the chat or on a command line. The tool never prints them.
5. **Run `replay` before release**, with `--effect-url` or `--effect-file`, so duplicates are tested too.

### Common mistakes

- **Replaying against real services.** `replay` runs your actual handler. Point the app at a test database and sandbox keys first.
- **Reading `unknown` or `inconclusive` as a pass.** They mean the test could not tell.
- **Committing captures.** They contain customer data. Secret-looking headers and query values are redacted, the body is not.
- **Fixing the symptom by re-serialising the JSON "correctly".** It works until the provider changes its formatting. Use the raw bytes.

## Compared with other skills

Looked at on 2026-12-24.

| | Focus | What webhook-sig adds |
|---|---|---|
| [webhookrelay/skills](https://github.com/webhookrelay/skills) `webhook-debug` | Hosted request bin with signed samples and an HMAC calculator | Explains a mismatch, tests your endpoint, and sends neither body nor secret to a service. Use theirs when you need a public URL |
| [meta/agentic-tools](https://github.com/meta/agentic-tools) `debug-webhooks` | Meta webhook subscriptions and delivery | Works for any HMAC provider, at the level of bytes |
| [samber/developer-platform-skills](https://github.com/samber/developer-platform-skills) `webhook-platform-design` | Designing webhooks that you send | The receiving side. Use theirs to design a platform |
| [jeremylongshore/tons-of-skills-marketplace](https://github.com/jeremylongshore/tons-of-skills-marketplace) `webhook-signature-validator` | A general outline, with no verification steps or code | Everything above |

## How far to trust it

- A cause is reported only when a full digest matches, so it is not a guess. It can still be a flaw in the *capture* rather than the app,
  and the report says which side it looked at.
- Recipes were checked against 13 signatures published by the vendors in their documentation or SDK tests (GitHub, Bitbucket, Slack, Standard
  Webhooks, Svix, Twilio, Square, HubSpot). The other 15 providers have a test value computed separately with OpenSSL, which confirms
  the arithmetic but not our reading of the page. `tests/vectors.json` marks each one.
- `replay` and `diagnose` were also tried against an Express app using the official `stripe` and `svix` packages.

Exit codes: 0 good, 1 problem found, 2 wrong input, 3 undetermined (a timestamp that was not judged, a replay case that could not
tell, nothing to audit). Do not treat 3 as a pass in CI.

## Troubleshooting

| Problem | Fix |
|---|---|
| `No listed mistake explains it` | The secret is not among those you gave, or the body was changed in a way that cannot be undone. Capture again, and copy the secret again from that endpoint's settings |
| `the headers fit several providers` | Name one with `--provider` |
| Signature matches but the exit code is 3 | The timestamp was not judged. Give the time the request arrived with `--received-at` (`now` for a fresh one) |
| `replay` says `inconclusive` after a 409 | The app takes the test requests for duplicates. Use an event with a realistic id (`evt_1` is too short to vary), or name the field with `--id-field` |
| `refused: the target is not this machine` | Intended. `replay` only sends to loopback addresses. In Docker, publish the port and use `127.0.0.1` |
| Valid request gets 403 or 419 in `replay` | CSRF protection. Exempt the webhook route |
| `environment variable ... is not set` | Add `--env-file .env`, or export it in the same shell |
| Body file made with PowerShell `>` | Windows PowerShell writes UTF-16. `diagnose` recognises it, but capture again to be sure |

## Limitations

- HMAC only. No Ed25519, RSA or ECDSA signatures (Discord, PayPal, SendGrid, Paddle Classic, Standard Webhooks `v1a` and `v2a`).
- If something before the capture sorted keys, rounded numbers or dropped repeated keys, the original cannot be rebuilt. If the app did it
  to an intact capture, its computed value reveals it: number and key handling follow JavaScript (compared with Node.js) and Python.
- At most two mistakes at once are found. JSON over 1 MB is not re-serialised, and very large bodies can hit the work limit, which
  the report mentions.
- Brotli and zstd bodies are not unpacked.
- `audit` matches text patterns within one file. It misses things and is sometimes wrong. Each finding carries a confidence level.
- `replay` sends up to 17 requests per run, and your handler processes every one it accepts. Results rest on the status code: an
  endpoint that answers 200 and reports the error in the body looks as if it accepted.
- Developed on Windows 11; see the tests workflow for other platforms.

## Development

```bash
python -m unittest discover -s tests
```

## Uninstall

Delete the `webhook-sig` skill folder, or run `/plugin uninstall webhook-sig@webhook-sig`. The only other file is a marker for the
first-run tips, in `%LOCALAPPDATA%\webhook-sig` on Windows or `~/.cache/webhook-sig` elsewhere.

## Credits

Text and code are original. The recipes follow each provider's documentation, linked in
`whsig.py providers`. MIT licence.
