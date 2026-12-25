"""Heuristic source scan for webhook handler mistakes. Text patterns, not data flow: every finding is a place to look."""
import bisect
import os
import re

import whs_core as core

LANGS = {".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
         ".py": "py", ".rb": "rb", ".go": "go", ".php": "php"}
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", "out", "target", "coverage", "venv", "env", "site-packages", "__pycache__"}
TEST_PATH = re.compile(r"(^|[/\\])(tests?|specs?|__tests__|__mocks__|fixtures|e2e)([/\\]|$)|[._-](test|spec)\.\w+$|(^|[/\\])test_[^/\\]*$|_test\.\w+$", re.I)
MAX_FILE, MAX_FILES = 1024 * 1024, 20000


def blank_comments(src, lang):
    """Replaces comments (and Python docstrings) with a space, keeping line breaks and string contents."""
    line = {"js": ("//",), "go": ("//",), "php": ("//", "#"), "py": ("#",), "rb": ("#",)}[lang]
    block = lang in ("js", "go", "php")
    quotes = {"js": "'\"`", "go": "'\"`", "php": "'\"", "py": "'\"", "rb": "'\""}[lang]
    out, i, n = [], 0, len(src)
    wipe = lambda t: re.sub(r"[^\n]+", " ", t)
    plain = re.compile(r"[^/#'\"`]+")
    while i < n:
        run = plain.match(src, i)
        if run:
            out.append(run.group())
            i = run.end()
            continue
        c = src[i]
        if block and src.startswith("/*", i):
            end = src.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(wipe(src[i:end]))
        elif any(src.startswith(m, i) for m in line) and not (lang == "rb" and i and not src[i - 1].isspace()):
            end = src.find("\n", i)
            end = n if end < 0 else end
            out.append(" ")
        elif lang == "py" and src[i:i + 3] in ('"""', "'''"):
            end = src.find(src[i:i + 3], i + 3)
            end = n if end < 0 else end + 3
            statement = re.search(r"(^|\n)[ \t]*$", src[max(0, i - 200):i])
            out.append(wipe(src[i:end]) if statement else src[i:end])
        elif c in quotes:
            end = i + 1
            while end < n and src[end] != c:
                if src[end] == "\n" and c != "`":
                    break
                end += 2 if src[end] == "\\" and not (lang == "go" and c == "`") else 1
            end = min(n, end + 1) if end < n and src[end] == c else min(n, end)
            out.append(src[i:end])
        else:
            end = i + 1
            out.append(c)
        i = end
    return "".join(out)


MAX_LINE, MAX_RUN = 2000, 200


def squash(code):
    """Shortens long words (embedded data) and cuts very long lines, so that no pattern can take quadratic time.
    Returns (code, whether a line was cut)."""
    code = re.sub(r"([\w$+/=.-]{%d})[\w$+/=.-]+" % MAX_RUN, r"\1", code)
    code = re.sub(r"[ \t]{%d,}" % MAX_RUN, " ", code)
    lines = code.split("\n")
    cut = any(len(x) > MAX_LINE for x in lines)
    return "\n".join(x[:MAX_LINE] for x in lines) if cut else code, cut


SIG_HEADERS = "|".join(re.escape(h) for h in sorted({h.lower() for p in core.load_providers() for h in p["signature_headers"] + [p["timestamp_header"]] if h}, key=len, reverse=True))
HEADER_IN_CODE = re.compile(SIG_HEADERS + "|" + SIG_HEADERS.replace(r"\-", "_"), re.I)
HMAC = re.compile(r"createHmac|hmac\.new|hmac\.New|hash_hmac|OpenSSL::HMAC|HMAC\.(?:hex)?digest|subtle\.(?:sign|verify)|hmac\.digest", re.I)
LIBRARY = re.compile(r"constructEvent|construct_event|ConstructEvent|new Webhook\(|\bWebhook\(|validateRequest|RequestValidator|WebhooksHelper|verifySignature\(|verify_signature\("
                     r"|unmarshal\(|webhooks\.(?:validate|verify|unmarshal)|ValidatePayload|ValidateSignature|parseEventNotification|parse_event_notification|EventNotificationHandler|notification_handler|SecretsVerifier")
ROUTE = re.compile(r"""(?:\.(?:post|all|route|Post|POST|HandleFunc|Handle)|path|re_path|Route::post|post)[ \t]{0,20}\(?\s{0,20}r?['"`][^'"`\n]*(?:webhook|/hooks?\b)[^'"`\n]*['"`]""", re.I)
SAFE = re.compile(r"timingSafeEqual|compare_digest|hmac\.Equal|ConstantTimeCompare|hash_equals|secure_compare|constant_time_compare|subtle\.verify|safeCompare|tsscmp", re.I)
WORD = r"(?:sig(?:nature)?s?|digest|hmac|mac|expected|computed|calculated|hash(?:ed)?)"
TRIVIAL = re.compile(r"^(?:|['\"]{2}|null|undefined|nil|None|true|false|True|False|-?\d+|0x\w+|['\"](?:string|undefined|object)['\"])$")
NOT_A_VALUE = re.compile(r"\.(?:length|byteLength|bytesize|size)\b|typeof|\b(?:len|strlen|count)\(", re.I)
NOT_A_SIGNATURE = re.compile(r"status|state|valid|missing|kind|mode|algorithm|version|scheme|type\b", re.I)
ENCODERS = re.compile(r"(?:^|[.:>_])\w*(?:encode|hex|b64|base64|tostring|sum|digest|string|str|bytes|buffer|from|lower|upper|downcase|trim|strip|sprintf|format|concat|slice|substr|decode|hash|prepend|join)\w*$", re.I)
OPERATOR = re.compile(r"===|!==|==|!=")
IDEMPOTENT = re.compile(r"idempot|dedup|duplicate|already[_ ]?(?:processed|handled|seen)|processed[_ ]?(?:events?|webhooks?|ids?)|\bseen\b|on conflict|ON DUPLICATE|INSERT IGNORE|insert_or_ignore|"
                        r"setnx|\bnx\s*[:=]|get_or_create|findOrCreate|find_or_create|firstOrCreate|create_or_find|upsert|UniqueConstraint|unique constraint|IntegrityError|RecordNotUnique|P2002|webhook-?_?id|"
                        r"X-GitHub-Delivery|X-Shopify-Webhook-Id|event[_.]?id\b", re.I)
CLOCK = re.compile(r"Date\.now|new Date\(|time\.time\(|time\.Now|time\.Since|Time\.(?:now|current|zone)|\btime\(\)|timezone\.now|datetime\.(?:now|utcnow)|tolerance|max_?age|performance\.now|microtime|dayjs\(|moment\(|DateTime\.|Temporal\.|Carbon|strtotime|differenceIn|\bnow\(", re.I)
TIMED = {"stripe-signature": "Stripe", "x-slack-request-timestamp": "Slack", "webhook-timestamp": "Standard Webhooks", "svix-timestamp": "Svix",
         "paddle-signature": "Paddle", "x-hubspot-request-timestamp": "HubSpot", "x-zm-request-timestamp": "Zoom"}
PARSED = {
    "js": r"JSON\.stringify\(\s*(?:await\s+)?(?:req|request|ctx\.request|event|c\.req)\b[\w.]*(?:body|json|payload)?|JSON\.stringify\(\s*\w+\.body\s*\)|JSON\.stringify\(\s*(?:body|payload|data|event)\s*\)",
    "py": r"\.model_dump_json\(|json\.dumps\(\s*\w+\.(?:dict|model_dump)\(|json\.dumps\(\s*(?:await\s+)?(?:request|req)\b|json\.dumps\(\s*(?:body|payload|data|event)\b|str\(\s*request\.(?:json|data|form)",
    "rb": r"params(?:\.to_unsafe_h|\.permit!)?\.to_json|request\.request_parameters\.to_json|JSON\.(?:generate|dump)\(\s*(?:params|payload|event|body)",
    "go": r"json\.Marshal(?:Indent)?\(\s*&?(?:event|evt|payload|body|data|req|msg|hook)\w*",
    "php": r"json_encode\(\s*(?:\$request->(?:all|input|json|post)|\$_POST|\$(?:payload|data|event|body))",
}


class File:
    def __init__(self, path, rel, lang, src):
        self.rel, self.lang, self.code = rel, lang, None
        self.code, self.cut = squash(blank_comments(src, lang))
        self.lines = self.code.split("\n")
        self.findings = []

    def line_of(self, pos):
        return self.code.count("\n", 0, pos) + 1

    def add(self, code, line, severity, confidence, why, fix):
        self.findings.append({"code": code, "location": "%s:%d" % (self.rel, line), "severity": severity, "confidence": confidence, "why": why, "fix": fix})


def is_relevant(code):
    header, mac, lib, route = (rx.search(code) for rx in (HEADER_IN_CODE, HMAC, LIBRARY, ROUTE))
    return bool(header or route or (mac and re.search("webhook", code, re.I)) or (lib and re.search("webhook", code, re.I)))


def mask_strings(text):
    """The same text with string contents replaced by underscores, so brackets and operators inside them do not count."""
    return re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`", lambda m: m.group()[0] + "_" * (len(m.group()) - 2) + m.group()[0], text)


def operands(text):
    """Yields (left, operator, right) for every equality test on the line, following brackets."""
    masked = mask_strings(text)
    for m in OPERATOR.finditer(masked):
        i, depth = m.start() - 1, 0
        while i >= 0 and m.start() - i < 300:
            c = masked[i]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if not depth:
                    break
                depth -= 1
            elif not depth and (c in ",;?" or c == ":" and masked[i - 1:i] != ":" and masked[i + 1:i + 2] != ":" or masked[i - 1:i + 1] in ("&&", "||")
                                or c == "=" and masked[i - 1:i] != "=" or c == ">" and masked[i - 1:i] == "="):
                break
            i -= 1
        j, depth = m.end(), 0
        while j < len(masked) and j - m.end() < 300:
            c = masked[j]
            if c in "([{" and not (c == "{" and not depth and masked[j - 1:j].isspace()):
                depth += 1
            elif c in ")]}{":
                if not depth:
                    break
                depth -= 1
            elif not depth and (c in ",;?" or c == ":" and masked[j + 1:j + 2] != ":" and masked[j - 1:j] != ":" or masked[j:j + 2] in ("&&", "||")):
                break
            j += 1
        keyword = r"^\s*(?:\b(?:return|if|elsif|elif|unless|while|not|and|or|assert|else|puts)\b\s*|!\s*(?!=))+"
        left = re.split(r"\s(?:and|or|if|unless)\s", text[i + 1:m.start()])[-1]
        right = re.split(r"\s(?:and|or|then|if|unless|else)\s", text[m.end():j] + " ")[0]
        yield re.sub(keyword, "", left).strip(), m.group(), right.strip()


ASSIGN = re.compile(r"(?:^|[;{(]|\b(?:const|let|var|final)\b)\s*([\w$.@]{1,80}(?:\s*,\s*[\w$]{1,80}){0,4})\s*(?::\s*[\w.<>\[\]]{1,60}\s*)?(?::=|\.=|\+=|=(?![=>~]))(.*)")


def assignments(f):
    """[(line, name, other names on the left, expression)], with calls that continue on the following lines joined."""
    out = []
    for n, text in enumerate(f.lines):
        for m in ASSIGN.finditer(text):
            expr, k = m.group(2), n + 1
            while k < len(f.lines) and k - n < 8 and (re.search(r"[(.,=+]\s*$", expr) or not expr.strip() or re.match(r"\s*(?:\?\.|\.|->)\w", f.lines[k])):
                expr += " " + f.lines[k].strip()
                k += 1
            names = [x.strip().lstrip("$@") for x in m.group(1).split(",")]
            out.append((n + 1, names[0], names[1:], expr))
    return out


def words_in(text):
    """Identifiers in the text. Fixed strings do not count, interpolated ones do."""
    text = re.sub(r"'[^'${#]*'|\"[^\"${#]*\"", " ", text)
    return set(re.findall(r"[A-Za-z_]\w*", re.sub(r"\b(?:this|self)\.", "", text)))


def taints(expr, names, source):
    """True if the expression is the source itself, or one of the names passed only through encoding or string building."""
    if SAFE.search(expr):
        return False
    if source.search(expr):
        return True
    if not words_in(expr) & names:
        return False
    calls = re.findall(r"([\w$.>:-]{1,80})\s*\(", mask_strings(expr))
    return all(ENCODERS.search(c) for c in calls if c.strip("$.>:-"))


def derived(f, source):
    """Names holding a value computed from the source pattern, following assignments within the file.
    Returns a function (line, words) -> those of the words that hold one, where the latest assignment above the line decides."""
    names, todo = set(), assignments(f)
    for _ in range(3):
        before = len(names)
        for _, first, _, expr in todo:
            if first != "_" and taints(expr, names, source):
                names.add(first.split(".")[-1])
        if len(names) == before:
            break
    history = {}
    for line, first, others, expr in todo:
        for t in [first] + others:  # the other names get something else, which ends an earlier meaning
            t = t.split(".")[-1]
            if t in names:
                history.setdefault(t, []).append((line, t not in others and taints(expr, names, source)))

    def at(line, words):
        out = set()
        for name in words & names:
            seen = history.get(name, [])
            above = bisect.bisect_right(seen, (line, True))
            if seen[above - 1][1] if above else any(ok for _, ok in seen):
                out.add(name)
        return out
    return at


CONSTANT_TIME = {"js": "Use crypto.timingSafeEqual on equal-length buffers.", "py": "Use hmac.compare_digest.", "rb": "Use ActiveSupport::SecurityUtils.secure_compare or Rack::Utils.secure_compare.",
                 "go": "Use hmac.Equal.", "php": "Use hash_equals."}


def check_compare(f):
    if not (HMAC.search(f.code) or HEADER_IN_CODE.search(f.code)):
        return
    computed_at = derived(f, HMAC)
    is_word = re.compile(WORD, re.I).search
    for number, text in enumerate(f.lines, 1):
        if "=" not in text and "(" not in text:
            continue
        computed = computed_at(number, words_in(text))
        if not computed and not is_word(text):
            continue
        for left, op, right in operands(text):
            pair = (left, right)
            if any(TRIVIAL.match(x) or NOT_A_VALUE.search(x) for x in pair) or SAFE.search(left + right):
                continue
            hit = any(taints(x, computed, HMAC) for x in pair)
            named = all(is_word(x) for x in pair) and any(re.search(r"sig(?:nature)?s?(?![a-z])|hmac", x, re.I) for x in pair) and not any(NOT_A_SIGNATURE.search(x) for x in pair)
            if hit or named:
                f.add("WHA01", number, "high", "high" if hit else "medium", "A signature is compared with %s, which stops at the first different byte and leaks timing." % op, CONSTANT_TIME[f.lang])
                break
        else:
            m = re.search(r"\b(bytes\.Equal|strings\.Compare|bytes\.Compare|strcmp|reflect\.DeepEqual)\((.*)", text)
            if m and (words_in(m.group(2)) & computed or HMAC.search(m.group(2)) or is_word(m.group(2))):
                f.add("WHA01", number, "high", "high" if words_in(m.group(2)) & computed else "medium", "%s is not constant-time." % m.group(1), CONSTANT_TIME[f.lang])


def check_parsed_body(f):
    if not (HMAC.search(f.code) or LIBRARY.search(f.code)):
        return
    pattern = re.compile(PARSED[f.lang])
    hashing = lambda t: bool(HMAC.search(t) or LIBRARY.search(t) or re.search(r"\.(?:update|Write)\(", t))
    named = {}
    for line, name, _, _ in assignments(f):
        if pattern.search(f.lines[line - 1]) and not re.search(r"jwt|b(?:ase)?64_?url", f.lines[line - 1], re.I):
            named[name] = line
    seen = set()

    def report(line, sure):
        if line not in seen:
            seen.add(line)
            f.add("WHA02", line, "high", "high" if sure else "medium", "The signed content is rebuilt from the parsed body, so the bytes can differ from what was signed.",
                  "Hash the raw request bytes. references/raw-body.md has a recipe per framework.")

    for m in pattern.finditer(f.code):
        line = f.line_of(m.start())
        if hashing(f.lines[line - 1]):
            report(line, True)
        elif re.search(r"\b(?:req|request|ctx|c\.req|params|_POST)\b", m.group()) and line not in named.values() and \
                not re.search(r"(?:res|response|reply)\.(?:end|send|json|write)\(|new Response\(|fetch\(|publish|queue|console\.|log(?:ger)?\.", f.lines[line - 1]):
            if hashing("\n".join(f.lines[max(0, line - 3):line])):  # inside a call that began just above
                report(line, False)
    if named:
        for text in f.lines:
            if hashing(text):
                args = text[text.find("("):]
                for name in words_in(args) & set(named):
                    report(named[name], True)


def check_middleware(f):
    if f.lang == "js":
        parser = re.search(r"\.use\(\s*(?:express|bodyParser|body_parser)\.json\(([^)]*)", f.code)
        route = ROUTE.search(f.code)
        if parser and route and parser.start() < route.start():
            tail = f.code[parser.start():parser.start() + 400]
            route_text = f.code[route.start():route.start() + 300]
            if "verify" not in tail:
                raw = re.search(r"\braw\(", route_text)
                f.add("WHA03", f.line_of(parser.start()), "high", "medium", "The JSON body parser runs before the webhook route%s, so the raw bytes are already consumed." % (
                    " (its express.raw then finds nothing to read)" if raw else ""),
                    "Register the webhook route with express.raw() above this line, or keep the bytes with express.json({ verify }).")
        if re.search(r"(^|/)pages/api/", f.rel.replace("\\", "/")) and (HEADER_IN_CODE.search(f.code) or LIBRARY.search(f.code)) \
                and not re.search(r"bodyParser\s*:\s*false", f.code):
            f.add("WHA03", 1, "high", "high", "Next.js parses the body of pages/api routes unless told not to.", "Add `export const config = { api: { bodyParser: false } }` and read the raw stream.")
    if f.lang == "py" and (HMAC.search(f.code) or LIBRARY.search(f.code)):
        for m in re.finditer(r"await\s+request\.(json|form)\(\)|request\.(get_json\(|json\b)", f.code):
            before = f.code[:m.start()]
            start = max(before.rfind("\ndef "), before.rfind("\nasync def "), before.rfind("\n    def "), 0)
            if not re.search(r"request\.(?:body|get_data|data|stream)\b", f.code[start:]) and (HMAC.search(f.code[start:]) or LIBRARY.search(f.code[start:])):
                f.add("WHA03", f.line_of(m.start()), "high", "medium", "The body is read as parsed data and the raw bytes are never read in this function.", "Read `await request.body()` (FastAPI) or `request.get_data()` (Flask) first, verify, then parse.")
                break


def check_time(f):
    if not HMAC.search(f.code):
        return
    low = f.code.lower().replace("_", "-")
    for header, name in TIMED.items():
        at = low.find(header)
        if at >= 0 and not CLOCK.search(f.code):
            if LIBRARY.search(f.code) and header in ("stripe-signature", "paddle-signature"):
                continue
            f.add("WHA04", f.line_of(at), "medium", "medium", "The %s timestamp is used but never compared with the clock in this file, so an old request can be replayed." % name,
                  "Reject timestamps outside the provider's window (usually 5 minutes) after checking the signature.")
            break


def check_idempotency(f):
    route = ROUTE.search(f.code)
    if (HMAC.search(f.code) or LIBRARY.search(f.code)) and route and not IDEMPOTENT.search(f.code):
        f.add("WHA05", f.line_of(route.start()), "medium", "low", "Nothing in this file looks like duplicate detection. Providers deliver at least once, so a retry could be processed twice. It may be handled elsewhere.",
              "Store the provider's event or delivery id under a unique constraint, in the same transaction as the work.")


def check_unverified(f):
    route = ROUTE.search(f.code)
    if route and not (HMAC.search(f.code) or LIBRARY.search(f.code) or HEADER_IN_CODE.search(f.code) or re.search(r"signature|verify", f.code, re.I)):
        f.add("WHA06", f.line_of(route.start()), "high", "low", "A webhook route is defined and nothing in this file verifies a signature. Middleware or another module may do it.", "Confirm where verification happens.")


def check_secret(f):
    for m in re.finditer(r"whsec_[A-Za-z0-9+/=]{20,}|pdl_ntfset_[a-z0-9]{20,}_[A-Za-z0-9+/]{16,}", f.code):
        f.add("WHA08", f.line_of(m.start()), "high", "high", "A signing secret is written in the source (value not shown).", "Move it to the environment or a secret manager, and roll it.")
    name = r"[A-Z][A-Z0-9_]*(?:SECRET|SIGNING|AUTH_TOKEN|WEBHOOK_KEY)[A-Z0-9_]*"
    patterns = (r"process\.env(?:\.%s|\[['\"]%s['\"]\])\s*(?:\|\||\?\?)\s*(['\"`])" % (name, name), r"(?:environ\.get|getenv)\(\s*['\"]%s['\"]\s*,\s*(['\"])" % name,
                r"ENV\.fetch\(\s*['\"]%s['\"]\s*,\s*(['\"])" % name, r"ENV\[['\"]%s['\"]\]\s*\|\|\s*(['\"])" % name, r"env\(\s*['\"]%s['\"]\s*,\s*(['\"])" % name)
    for pattern in patterns:
        for m in re.finditer(pattern, f.code):
            if re.search(r"SECRET_KEY\b|JWT|SESSION|COOKIE|AWS|OAUTH|CLIENT_ID", m.group()):
                continue  # API and session keys, not signing secrets
            f.add("WHA07", f.line_of(m.start()), "high", "high", "The webhook secret falls back to a fixed string when it is not configured. Anyone can sign with a known or empty key.", "Fail at start-up when the secret is missing.")
    for number, text in enumerate(f.lines, 1):
        m = re.search(r"(?:console\.\w+|print|logg?(?:er|ing)?\.\w+|puts|error_log|Printf|Println)\(?(.*)", text)
        if m:
            args = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", m.group(1)) if "{" not in m.group(1) else m.group(1)
            if re.search(r"\b\w*(?:webhook_?secret|signing_?secret|endpoint_?secret|expected_?sig\w*|computed_?sig\w*|expected_?hmac)\b", args, re.I):
                f.add("WHA09", number, "medium", "medium", "A secret or the computed signature is logged. The computed value is a valid signature for whatever body was sent.", "Remove the log line, or log only whether it matched.")


def check_length(f):
    if f.lang == "js":
        m = re.search(r"timingSafeEqual\(", f.code)
        if m and not re.search(r"(?:byteLength|length)\s*(?:!==?|===?)|(?:!==?|===?)\s*[\w.]*(?:byteLength|length)|try\s*\{", f.code) and "createHash" not in f.code:
            f.add("WHA10", f.line_of(m.start()), "low", "medium", "timingSafeEqual throws when the lengths differ, so a malformed signature causes a 500 instead of a 4xx.", "Compare the lengths first and reject when they differ.")


def check_csrf(f):
    if f.lang == "py" and re.search(r"from django|import django", f.code) and HEADER_IN_CODE.search(f.code) and re.search(r"def \w+\(request", f.code) \
            and not re.search(r"csrf_exempt|APIView|api_view", f.code):
        f.add("WHA11", f.line_of(re.search(r"def \w+\(request", f.code).start()), "medium", "medium", "This Django view is not marked csrf_exempt here, so provider requests would get a 403.", "Add @csrf_exempt to the webhook view only.")


CHECKS = (check_compare, check_parsed_body, check_middleware, check_time, check_idempotency, check_unverified, check_secret, check_length, check_csrf)


def walk(root, include_tests):
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    count = 0
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            rel = os.path.relpath(os.path.join(base, name), root).replace("\\", "/")
            if os.path.splitext(name)[1].lower() in LANGS and not name.endswith((".min.js", ".d.ts")) and (include_tests or not TEST_PATH.search(rel)):
                count += 1
                if count > MAX_FILES:
                    return
                yield os.path.join(base, name), rel


def audit(root, include_tests=False):
    if not os.path.exists(root):
        raise core.InputError("the path to audit does not exist (not shown)")
    findings, scanned, relevant, skipped, cut = [], 0, [], [], []
    for path, rel in walk(root, include_tests):
        lang = LANGS.get(os.path.splitext(path)[1].lower())
        if not lang:
            raise core.InputError("%s: this file type is not covered (JS, TS, Python, Ruby, Go, PHP)" % rel)
        try:
            src = core.decode_text(core.read_limited(path, MAX_FILE, rel))
        except core.InputError:
            skipped.append(rel)
            continue
        scanned += 1
        f = File(path, rel, lang, src)
        if not is_relevant(f.code):
            continue
        relevant.append(rel)
        if f.cut:
            cut.append(rel)
        for check in CHECKS:
            check(f)
        findings += f.findings
    rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda x: (rank[x["severity"]], rank[x["confidence"]], x["location"]))
    return {"scanned": scanned, "webhook_files": relevant, "skipped": skipped, "partly_read": cut, "truncated": scanned + len(skipped) >= MAX_FILES, "findings": findings}
