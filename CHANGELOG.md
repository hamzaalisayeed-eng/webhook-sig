# Changelog

## 1.0.0 - 2026-12-24

First release.

- `verify` and `diagnose` for 23 providers, plus custom HMAC schemes through `--spec`.
- `diagnose` can also explain a wrong signature computed by the app.
- `sign` for test fixtures, `replay` with negative cases (this machine only), `capture` for exact request bytes.
- `audit`: heuristic scan of JS, TS, Python, Ruby, Go and PHP handlers.
- References on raw bodies per framework, custom providers and hardening.
