#!/usr/bin/env python3
"""whsig: verify, diagnose, sign, replay, capture and audit webhook signatures. Python 3.9+, standard library only."""
import argparse
import json
import math
import os
import re
import sys
import time

import whs_core as core

EXIT = """exit codes: 0 good, 1 problem found (mismatch, cause, failed case, audit finding), 2 wrong input, 3 undetermined (for
example a timestamp that was not judged, or a replay case that could not tell)"""
TIPS = """webhook-sig tips (shown once; `whsig.py tips` repeats them):
- Start from exact bytes: `capture` records a request on localhost without altering it. A copy-paste usually breaks the signature.
- The most useful extra input is the signature your app computed for that same request: pass it with --app-signature-file.
- Keep secrets in environment variables, an --env-file or a file. Never type them into a chat or a command.
- `replay` runs your real handler. Point the app at test databases and sandbox keys first."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # The default message repeats the arguments, which could contain a pasted secret.
        safe = "unrecognised or misplaced arguments (not shown, in case one is a secret)" if "unrecognized" in message or "invalid choice" in message else message
        safe = re.sub(r"(invalid \w+ value): .*", r"\1", safe)
        self.print_usage(sys.stderr)
        self.exit(2, "error: %s\n" % safe)


def first_use_tips():
    try:
        if os.environ.get("CI") or os.environ.get("WHSIG_NO_TIPS"):
            return
        base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        if not base:
            return
        folder = os.path.join(base, "webhook-sig")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "tips-shown"), "x"):
            pass
        print(TIPS, file=sys.stderr)
    except (OSError, ValueError):
        pass


def parse_received(text):
    if not text:
        return None
    if text == "now":
        return time.time()
    value = core.parse_time(text)
    if value is None:
        raise core.InputError("--received-at takes `now`, epoch seconds, or ISO 8601 with a UTC offset")
    return value


def choose_provider(args, headers, notes):
    if args.spec or args.provider != "auto":
        return core.find_provider(args.provider, args.spec)
    found = core.detect_providers(headers)
    if not found:
        raise core.InputError("no known signature header in the request. Name the provider with --provider, or describe it with --spec")
    if len({core.scheme(p) for p in found}) > 1:
        raise core.InputError("the headers fit several providers (%s). Choose one with --provider" % ", ".join(p["id"] for p in found))
    if len(found) > 1:
        notes.append("the headers fit %s, which sign the same way" % ", ".join(p["id"] for p in found))
    return found[0]


def write_new(path, data, force=False):
    try:
        with open(path, "wb" if force else "xb") as f:
            f.write(data)
    except FileExistsError:
        raise core.InputError("%s already exists; choose another name or add --force" % path)
    except OSError as e:
        raise core.InputError("cannot write the output file: %s" % (e.strerror or type(e).__name__))


def emit(args, obj, lines):
    print(json.dumps(obj, indent=2, ensure_ascii=False) if args.json else "\n".join(lines))


def time_line(t):
    s = t["status"]
    if s in ("fresh", "stale", "future"):
        return "%s (%s s old, limit %s s: %s)" % (s.upper(), t["age_seconds"], t["tolerance_seconds"], t["tolerance_source"])
    return {"not_signed": "not signed by this provider, so replays must be stopped by duplicate detection",
            "not_judged": "NOT JUDGED; pass --received-at with the time the request arrived", "missing": "MISSING", "unreadable": "UNREADABLE"}[s]


# ---------------------------------------------------------------- commands

def cmd_verify(args):
    notes = []
    req = core.load_request(args.body, args.headers, args.request, args.method, args.url)
    p = choose_provider(args, req.headers, notes)
    secrets = core.load_secrets(args.secret_env, args.secret_file, args.env_file)
    r = core.verify(p, req, secrets, parse_received(args.received_at))
    r["notes"] = notes
    bad_time = r["timestamp"]["status"] in ("stale", "future", "missing", "unreadable")
    code = 3 if r["signature"] == "unsupported" else 1 if r["signature"] != "match" or bad_time else \
        3 if r["timestamp"]["status"] == "not_judged" else 0
    lines = ["SIGNATURE: %s%s" % (r["signature"].upper(), " with " + r["matched_secret"] if r["matched_secret"] else ""),
             "TIMESTAMP: " + time_line(r["timestamp"]), "provider:  %s (%s)" % (p["id"], p["doc"] or "own spec")]
    lines += ["note: " + n for n in r["problems"] + notes]
    if r["signature"] == "mismatch":
        lines.append("next: run `diagnose` with the same arguments to find out why")
    emit(args, r, lines)
    return code


def cmd_diagnose(args):
    import whs_diagnose as diag
    notes = []
    req = core.load_request(args.body, args.headers, args.request, args.method, args.url)
    p = choose_provider(args, req.headers, notes)
    secrets = core.load_secrets(args.secret_env, args.secret_file, args.env_file)
    app = None
    if args.app_signature_file and args.app_signature_env:
        raise core.InputError("use either --app-signature-file or --app-signature-env")
    if args.app_signature_file:
        app = core.decode_text(core.read_limited(args.app_signature_file, 65536, "the --app-signature-file")).strip()
    elif args.app_signature_env:
        app = core.read_env(args.app_signature_env, {}).decode("utf-8", "replace").strip()
    if app == "":
        raise core.InputError("the app's signature is empty")
    r, rebuilt = diag.diagnose(p, req, secrets, parse_received(args.received_at), app, args.also_url or ())
    r["notes"] = notes
    if args.write_body:
        if rebuilt is None:
            causes = [c["code"] for m in (r.get("app") or {}).get("matches", []) for c in m["causes"]]
            r["notes"].append("--write-body: nothing written. " + (
                "The captured body is the one that was signed." if r["documented_check"]["signature"] == "match" else
                "The mistake found is not in the body." if r["matches"] else "No cause was found, so the original body is not known.")
                + (" The app changed its own copy of it." if any(c.startswith(("BODY_", "FORM_")) for c in causes) else ""))
        else:
            write_new(args.write_body, rebuilt)
            r["body_written"] = args.write_body
    first = r["documented_check"]
    problem = bool(r["matches"] or r.get("app", {}).get("matches") or [f for f in r["findings"] if f["severity"] == "high"])
    code = 1 if problem else 0 if first["signature"] == "match" and not app and first["timestamp"]["status"] != "not_judged" else 3
    lines = ["VERDICT: " + r["verdict"], "", "as documented: signature %s%s; timestamp %s" % (
        first["signature"], " with " + first["matched_secret"] if first["matched_secret"] else "", time_line(first["timestamp"]))]
    lines += ["  " + x for x in first["problems"]]
    for title, block in (("captured request", r), ("app's value", r.get("app") or {})):
        if title == "app's value" and block and block["verdict"] != r["verdict"]:
            lines += ["", "APP: " + block["verdict"]]
        for m in block.get("matches", []):
            lines += ["", "%s: %s" % (title, m["summary"]), "  secret: " + m["secret"]]
            if "difference" in m:
                d = m["difference"]
                lines.append("  captured body %d bytes, hashed body %d bytes, first difference at byte %d" % (d["captured_bytes"], d["hashed_bytes"], d["first_different_byte"]))
            for c in m["causes"]:
                lines += ["  [%s] %s" % (c["code"], c["why"]), "    fix: " + c["fix"]]
    for f in r["findings"]:
        lines += ["", "[%s] %s: %s" % (f["code"], f["location"], f["why"]), "  fix: " + f["fix"]]
    if r["facts"]:
        lines += ["", "facts:"] + ["  - " + f["text"] for f in r["facts"]]
    for title, block in (("tried", r["tried"]), ("tried for the app's value", (r.get("app") or {}).get("tried"))):
        if block:
            v = block["variants"]
            lines += ["", "%s: %d body, %d secret and %d recipe variants, alone and in pairs%s" % (
                title, v["body"], v["secret"], v["recipe"], "" if block["complete"] else " (stopped at the work limit)")]
    if r["not_ruled_out"]:
        lines += ["not ruled out:"] + ["  - " + x for x in r["not_ruled_out"]]
    lines += ["note: " + n for n in notes]
    if r.get("next"):
        lines += ["", "next: " + r["next"]]
    emit(args, r, lines)
    return code


def cmd_sign(args):
    p = core.find_provider(args.provider, args.spec)
    if len(args.secret_env or []) + len(args.secret_file or []) > 1:
        raise core.InputError("sign takes one secret")
    s = core.load_secrets(args.secret_env, args.secret_file, args.env_file)[0]
    key = core.derive_key(p, s.value)
    if key is None:
        raise core.InputError("%s is not valid %s, which %s secrets are" % (s.label, p["secret"], p["name"]))
    if args.timestamp is not None:
        if "{timestamp}" not in p["signed"]:
            raise core.InputError("--timestamp has no effect here: %s" % ("%s signs the time in the %s field of the body, so edit the body" % (
                p["name"], p["body_timestamp"]) if p["body_timestamp"] else "%s signs no timestamp" % p["name"]))
        if core.parse_time(args.timestamp, p["timestamp_unit"]) is None:
            raise core.InputError("--timestamp must be an epoch value or ISO 8601")
    if args.id is not None and not p["id_header"] and not (p["dedupe"] or {}).get("header"):
        raise core.InputError("--id has no effect here: %s sends no message id header" % p["name"])
    core.check_header_value(args.id, "--id")
    core.check_header_value(args.content_type, "--content-type")
    core.check_method(args.method)
    core.check_url(args.url)
    body = core.read_limited(args.body, core.MAX_BODY, "the --body file")
    headers, url = core.sign(p, key, body, args.content_type, args.timestamp, args.id, args.url, args.method)
    text = "".join("%s: %s\n" % h for h in headers)
    if args.out:
        write_new(args.out, text.encode("utf-8"), args.force)
    obj = {"provider": p["id"], "secret": s.label, "headers": dict(headers), "url": core.mask_url(url), "written": args.out}
    lines = ["wrote " + args.out] if args.out else [text.rstrip()]
    if url and url != args.url:
        lines.append("# signed URL: " + core.mask_url(url))
    emit(args, obj, lines)
    return 0


def cmd_replay(args):
    import whs_replay
    p = core.find_provider(args.provider, args.spec)
    secrets = core.load_secrets(args.secret_env, args.secret_file, args.env_file)
    if len(secrets) > 1:
        raise core.InputError("replay takes one secret, the one the app uses")
    if args.effect_url and args.effect_file:
        raise core.InputError("use either --effect-url or --effect-file")
    if not (math.isfinite(args.timeout) and 0 < args.timeout <= 600):
        raise core.InputError("--timeout must be between 0 and 600 seconds")
    core.check_header_value(args.content_type, "--content-type")
    core.check_method(args.method)
    core.check_url(args.url)
    body = core.read_limited(args.body, core.MAX_BODY, "the --body file")
    event = {}
    rows = whs_replay.replay(p, secrets[0], body, args.target, args.content_type, args.url, args.method, args.timeout,
                             args.effect_url, args.effect_file, args.case, id_field=args.id_field, info=event)
    order = {"fail": 1, "inconclusive": 3, "warn": 0, "unknown": 3, "pass": 0, "n/a": 0}
    codes = {order[r["result"]] for r in rows}
    code = 1 if 1 in codes else 3 if 3 in codes else 0
    counts = {}
    for r in rows:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    lines = ["%-13s %-18s %s  %s" % (r["result"].upper(), r["case"], r["status"] or "---", r["detail"] or r["note"]) for r in rows]
    lines.append("event id: " + event["note"])
    if event["body_time"]:
        lines.append("time: `%s` in the body was set to the time of sending, in `valid` too" % event["body_time"])
    lines.append("RESULT: " + ", ".join("%d %s" % (n, k) for k, n in sorted(counts.items())))
    if counts.get("unknown"):
        advice = "the effect you named did not change after an accepted event; check that it counts this event type" if args.effect_url or args.effect_file else \
            "to test them, add --effect-url URL (a local GET that returns a count) or --effect-file PATH (a file the handler writes to)"
        lines.append(("no failures; " if code == 3 and not counts.get("inconclusive") else "") + "duplicates untested: " + advice)
    emit(args, {"provider": p["id"], "target": core.mask_url(args.target), "cases": rows, "counts": counts, "event_id": event}, lines)
    return code


def cmd_capture(args):
    import whs_replay
    if not 100 <= args.status <= 599 or args.status < 200:
        raise core.InputError("--status must be between 200 and 599")
    if not 0 <= args.port <= 65535:
        raise core.InputError("--port must be between 0 and 65535")
    if args.count < 1 or args.seconds < 1:
        raise core.InputError("--count and --seconds must be at least 1")
    saved = whs_replay.capture(args.port, args.out, args.count, args.seconds, args.status,
                               lambda text: print(text, file=sys.stderr, flush=True))
    broken = [s for s in saved if not s["complete"]]
    lines = ["%s%s %s, %d bytes: %s and .headers" % ("" if s["complete"] else "INCOMPLETE ", s["method"], s["path"], s["bytes"], s["body"]) for s in saved] or ["nothing arrived"]
    if broken:
        lines.append("An incomplete body ended before its announced length. Its signature cannot match; have it sent again.")
    for s in saved:
        if s["query_redacted"]:
            lines.append("%s: secret-looking values in the query string were redacted.%s" % (s["headers"], " %s signs the URL, so these files alone cannot be verified: "
                         "give the full original URL with --url, or capture again without the secret in the URL." % s["url_signed_by"] if s["url_signed_by"] else ""))
    if saved:
        lines.append("These files hold real request data. Keep them out of version control.")
    emit(args, {"captured": saved}, lines)
    return 0 if saved and not broken else 3


def cmd_audit(args):
    import whs_audit
    r = whs_audit.audit(args.path, args.include_tests)
    lines = []
    for f in r["findings"]:
        lines += ["%s %s [%s severity, %s confidence]" % (f["code"], f["location"], f["severity"], f["confidence"]), "  " + f["why"], "  fix: " + f["fix"]]
    lines += ["%d files read, %d with webhook code, %d findings" % (r["scanned"], len(r["webhook_files"]), len(r["findings"]))]
    if not r["webhook_files"]:
        lines.append("No webhook handler was recognised, so nothing was checked.")
    elif not r["findings"]:
        lines.append("No known pattern found. This is a text scan, so it is not proof; use `replay` to test the behaviour.")
    if r["skipped"]:
        lines.append("not read (too large or unreadable): " + ", ".join(r["skipped"][:10]))
    if r["partly_read"]:
        lines.append("very long lines were cut in: " + ", ".join(r["partly_read"][:10]))
    if r["truncated"]:
        lines.append("stopped at the file limit: point it at a smaller folder")
    emit(args, r, lines)
    return 1 if r["findings"] else 0 if r["webhook_files"] and not r["skipped"] and not r["truncated"] and not r["partly_read"] else 3


def cmd_providers(args):
    rows = [core.find_provider(args.show)] if args.show else core.load_providers()
    if args.show:
        p = rows[0]
        lines = ["%s (%s)" % (p["name"], p["id"]), "header:    " + " or ".join(p["signature_headers"]), "signed:    " + p["signed"],
                 "algorithm: HMAC-%s, %s" % (p["algorithm"].upper(), p["encoding"]),
                 "secret:    " + ("text, used as it is" if p["secret"] == "utf8" else "base64-decoded after whsec_"),
                 "timestamp: " + (p["timestamp_header"] or ("in the signature header" if p["format"]["type"] == "pairs" else "body field " + p["body_timestamp"] if p["body_timestamp"] else "none signed")),
                 "window:    " + ("%d s, from %s" % (p["tolerance_seconds"], p["tolerance_source"]) if p["tolerance_seconds"] else "not documented"),
                 "docs:      %s (checked %s)" % (p["doc"], p["checked"])] + ["- " + n for n in p["notes"]]
    else:
        lines = ["%-18s %-30s %s" % (p["id"], p["signature_headers"][0], p["doc"]) for p in rows]
    emit(args, rows[0] if args.show else {"providers": rows}, lines)
    return 0


def cmd_tips(args):
    print(TIPS)
    return 0


def build_parser():
    ap = Parser(prog="whsig.py", description=__doc__, epilog=EXIT, allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=Parser)

    def command(name, func, text):
        c = sub.add_parser(name, help=text, description=text, epilog=EXIT, allow_abbrev=False)
        c.set_defaults(func=func)
        if name != "tips":
            c.add_argument("--json", action="store_true", help="machine-readable output")
        return c

    def secret_args(c):
        c.add_argument("--secret-env", action="append", metavar="NAME", help="environment variable holding the secret; repeatable, first = the one the app uses")
        c.add_argument("--secret-file", action="append", metavar="PATH", help="file holding the secret; one final line ending is ignored; repeatable")
        c.add_argument("--env-file", metavar="PATH", help="look the --secret-env names up in this .env file first")

    def provider_args(c, auto):
        c.add_argument("--provider", default="auto" if auto else "custom", help="provider id, see `providers`" + ("; default: from the headers" if auto else ""))
        c.add_argument("--spec", metavar="PATH", help="JSON description of a provider that is not built in, see references/providers.md")

    def request_args(c):
        c.add_argument("--body", metavar="PATH", help="the raw request body, byte for byte")
        c.add_argument("--headers", metavar="PATH", help="the headers, as `Name: value` lines or JSON")
        c.add_argument("--request", metavar="PATH", help="one raw HTTP request instead of --body and --headers")
        c.add_argument("--url", help="the public URL the provider calls (Twilio, Square, HubSpot)")
        c.add_argument("--method", help="HTTP method (default: from the capture, else POST)")
        c.add_argument("--received-at", metavar="TIME", help="when the request arrived: now, epoch seconds or ISO 8601")

    c = command("verify", cmd_verify, "check a captured request exactly as the provider documents it")
    provider_args(c, True), request_args(c), secret_args(c)
    c = command("diagnose", cmd_diagnose, "find out why a signature does not match")
    provider_args(c, True), request_args(c), secret_args(c)
    c.add_argument("--app-signature-file", metavar="PATH", help="file with the signature your app computed for this request")
    c.add_argument("--app-signature-env", metavar="NAME", help="the same, from an environment variable")
    c.add_argument("--also-url", action="append", metavar="URL", help="another URL that may have been signed; repeatable")
    c.add_argument("--write-body", metavar="PATH", help="write the reconstructed original body to a new file")
    c = command("sign", cmd_sign, "make signed headers for a local test fixture, with your own test secret")
    provider_args(c, False), secret_args(c)
    c.add_argument("--body", required=True, metavar="PATH")
    c.add_argument("--out", metavar="PATH", help="write the headers to this file instead of printing them")
    c.add_argument("--force", action="store_true", help="overwrite --out")
    for name, text in (("--url", "URL to sign (Twilio, Square, HubSpot)"), ("--timestamp", "default: now"), ("--id", "message id")):
        c.add_argument(name, help=text)
    c.add_argument("--method", default="POST")
    c.add_argument("--content-type", default="application/json")
    c = command("replay", cmd_replay, "send good and bad signed requests to an endpoint on this machine")
    provider_args(c, False), secret_args(c)
    c.add_argument("--target", required=True, metavar="URL", help="localhost, 127.x.x.x or ::1 only")
    c.add_argument("--body", required=True, metavar="PATH", help="a realistic event body")
    c.add_argument("--url", help="the public URL the app believes it has (Twilio, Square, HubSpot); default: the target")
    c.add_argument("--method", default="POST")
    c.add_argument("--content-type", default="application/json")
    c.add_argument("--timeout", type=float, default=10.0, help="seconds per request")
    c.add_argument("--effect-url", metavar="URL", help="local GET URL whose answer changes when an event is processed, to test duplicates")
    c.add_argument("--effect-file", metavar="PATH", help="local file that changes when an event is processed")
    c.add_argument("--id-field", metavar="NAME", help="top-level JSON field holding the event id, if it is not id or event_id")
    c.add_argument("--case", action="append", help="run only this case (plus valid); repeatable")
    c = command("capture", cmd_capture, "record requests byte for byte on 127.0.0.1")
    c.add_argument("--port", type=int, default=8788)
    c.add_argument("--out", default="webhook-captures", metavar="DIR")
    c.add_argument("--count", type=int, default=1)
    c.add_argument("--seconds", type=int, default=300)
    c.add_argument("--status", type=int, default=503, help="answer to send; 503 makes most providers retry later")
    c = command("audit", cmd_audit, "scan source code for common webhook mistakes (heuristic)")
    c.add_argument("path")
    c.add_argument("--include-tests", action="store_true")
    c = command("providers", cmd_providers, "list the built-in providers and their documentation")
    c.add_argument("--show", metavar="ID")
    command("tips", cmd_tips, "show the first-use tips again")
    return ap


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    if args.cmd != "tips":
        first_use_tips()
    try:
        return args.func(args)
    except core.InputError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
