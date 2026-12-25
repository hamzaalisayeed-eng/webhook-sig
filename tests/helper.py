import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SCRIPTS = os.path.join(ROOT, "skills", "webhook-sig", "scripts")
sys.path.insert(0, SCRIPTS)
sys.dont_write_bytecode = True

import whs_core as core  # noqa: E402


def vectors():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json"), encoding="utf-8") as f:
        return json.load(f)


def request(body, headers, url=None, method="POST"):
    body = body.encode("utf-8") if isinstance(body, str) else body
    pairs = headers.items() if isinstance(headers, dict) else headers
    return core.Request(body, core.Headers(pairs), method, url)


def secrets(*values):
    return [core.Secret("env:S%d" % i, v if isinstance(v, bytes) else v.encode()) for i, v in enumerate(values, 1)]


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="whsig é ")  # space and non-ASCII on purpose
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)
        return self.path(name)

    def cli(self, *args, code=0, env=None):
        full = {**os.environ, "WHSIG_NO_TIPS": "1", "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "whsig.py"), *args], cwd=self.dir, env=full,
                           capture_output=True, timeout=90)
        self.out, self.err = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
        if code is not None:
            self.assertEqual(r.returncode, code, self.out + self.err)
        return self.out

    def cli_json(self, *args, **kw):
        return json.loads(self.cli(*args, "--json", **kw))
