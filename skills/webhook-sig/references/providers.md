# Providers and custom schemes

`whsig.py providers --show ID` prints each recipe, its quirks and the documentation page. The data is in
`scripts/providers.json`, with the date each page was read. If a check fails for no visible reason, compare the entry with
the live page: providers do change their schemes.

## Often confused

| Mix-up | Difference |
|---|---|
| `whsec_` in Stripe and in Svix / Standard Webhooks / GitLab | Stripe uses the whole string as the key. The others base64-decode the part after the prefix |
| `X-Hub-Signature` at GitHub and at Bitbucket | Legacy SHA-1 at GitHub, SHA-256 at Bitbucket |
| Typeform's `sha256=` | Followed by base64, not hex |
| Vercel and Twilio | SHA-1 by default |
| HubSpot's and Linear's time | Milliseconds |
| Zendesk's secret | Looks like base64, but is used as text |
| Shopify's key | The app's client secret, not the Admin API token |
| Meta's key | The App Secret, not the verify token |
| Paddle's window | 5 seconds in its SDKs, where 5 minutes is usual |

## Describing another scheme

For any HMAC scheme, write a JSON file and pass `--spec file.json` in place of `--provider`:

```json
{
  "name": "Acme",
  "signature_headers": ["X-Acme-Signature"],
  "format": {"type": "pairs", "separator": ",", "signature_key": "v1", "timestamp_key": "t"},
  "signed": "{timestamp}.{body}",
  "algorithm": "sha256",
  "encoding": "hex",
  "secret": "utf8",
  "tolerance_seconds": 300
}
```

| Key | Values |
|---|---|
| `format` | `{"type": "prefix", "prefix": "sha256="}` for one value (default: no prefix). `{"type": "list", "separator": " ", "prefix": "v1,"}` for several. `pairs`, as above, for `t=...,v1=...` |
| `signed` | A template of `{body}`, `{timestamp}`, `{id}`, `{url}`, `{method}` and fixed text |
| `algorithm` | `sha1`, `sha256` (default), `sha384`, `sha512` |
| `encoding` | `hex` (default), lower case, or `base64` |
| `secret` | `utf8` (default), `base64` (a `whsec_` prefix is removed first) or `hex` |
| `timestamp_header`, `timestamp_unit` | Needed if the time is signed and comes in its own header. `s` (default), `ms` or `iso` |
| `id_header` | Needed if `{id}` is signed |
| `body_timestamp` | A field in the JSON body that holds the time, if the header has none |

Take these from the provider's own documentation, and try the example values it publishes before trusting the file.

## Not covered

Public-key signatures (Discord, PayPal, SendGrid, Paddle Classic, Standard Webhooks `v1a` and `v2a`), signatures inside the
body, mutual TLS, and plain shared tokens such as `X-Gitlab-Token`.
