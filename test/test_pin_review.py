# SPDX-License-Identifier: MIT
"""Offline tests for pin-review.py: no npm, no network. Packages and lockfiles here are invented."""
import base64
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pin_review", ROOT / "pin-review.py")
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


def write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def result(**over):
    r = {"name": "demo-pkg", "version": "1.0.0", "key": "node_modules/demo-pkg", "integrity": "ok", "publisher": "someone",
         "maintainers": ["someone"], "provenance": True, "repository": "git+https://example.invalid/demo-pkg.git",
         "published": "2030-01-01T00:00:00Z", "version_count": 3, "deprecated": None, "license": "MIT", "unpacked_size": 1,
         "dependencies": {}, "peerDependencies": {}, "install_scripts": {}, "hits": {}, "hosts": {}, "env": [],
         "opaque": [], "native": [], "gyp": False}
    r.update(over)
    return r


class SpecTest(unittest.TestCase):
    def test_exact_versions_only(self):
        self.assertEqual(pr.parse_spec("npm:demo-pkg@1.2.3"), ("demo-pkg", "1.2.3"))
        self.assertEqual(pr.parse_spec("npm:@scope/demo@0.1.0-rc.1"), ("@scope/demo", "0.1.0-rc.1"))
        for bad in ("demo-pkg@1.2.3", "npm:demo-pkg@^1.2.3", "npm:demo-pkg@latest", "npm:demo-pkg", "npm:Demo@1.0.0"):
            with self.assertRaises(SystemExit):
                pr.parse_spec(bad)


class ClosureTest(unittest.TestCase):
    def test_node_resolution_and_unreachable(self):
        lock = {
            "": {"name": "base"},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1", "c": "^2"}},
            "node_modules/a/node_modules/b": {"version": "1.5.0"},
            "node_modules/b": {"version": "2.0.0"},
            "node_modules/c": {"version": "2.1.0", "optionalDependencies": {"d": "*"}},
            "node_modules/d": {"version": "0.0.1"},
            "node_modules/unrelated": {"version": "9.9.9"},
        }
        got = set(pr.closure(lock, "a"))
        self.assertEqual(got, {"node_modules/a", "node_modules/a/node_modules/b", "node_modules/c", "node_modules/d"})
        with self.assertRaises(RuntimeError):
            pr.closure(lock, "missing")


class IntegrityTest(unittest.TestCase):
    def test_match_and_mismatch(self):
        f = Path(tempfile.mkdtemp()) / "p.tgz"
        f.write_bytes(b"invented tarball bytes")
        good = "sha512-" + base64.b64encode(hashlib.sha512(f.read_bytes()).digest()).decode()
        self.assertEqual(pr.check_integrity(f, good), "ok")
        self.assertTrue(pr.check_integrity(f, "sha512-AAAA").startswith("MISMATCH"))
        self.assertEqual(pr.check_integrity(f, None), "no integrity in lockfile")


class ScanTest(unittest.TestCase):
    def test_signals(self):
        root = Path(tempfile.mkdtemp())
        write(root, "index.js", "\n".join([
            "const cp = require('child_process');",
            "globalThis.fetch = wrapped;",
            "fetch('https://api.example.net/v1/x');",
            "const t = process.env.DEMO_TOKEN;",
            "readFileSync(home + '/.ssh/id_rsa');",
            "new Function('return 1')();",
            "run('npm install other-pkg');",
        ]))
        write(root, "lib/blob.js", "const b = '" + "A" * 700 + "';")
        write(root, "binding.gyp", "{}")
        write(root, "README.md", "fetch('https://ignored.example.org')")
        s = pr.scan_files(root)
        for cat in ("process spawn", "fetch/WebSocket patching", "network call", "env access", "credential paths", "dynamic code", "self-update"):
            self.assertIn(cat, s["hits"], cat)
        self.assertEqual(s["hosts"], {"api.example.net": 1})
        self.assertEqual(s["env"], ["DEMO_TOKEN"])
        self.assertTrue(s["gyp"])
        self.assertTrue(any("base64" in o for o in s["opaque"]))

    def test_clean_package(self):
        root = Path(tempfile.mkdtemp())
        write(root, "index.js", "module.exports = (a, b) => a + b;\n")
        s = pr.scan_files(root)
        self.assertEqual((s["hits"], s["hosts"], s["opaque"], s["native"], s["gyp"]), ({}, {}, [], [], False))


class ReportTest(unittest.TestCase):
    def run_report(self, results):
        out = Path(tempfile.mkdtemp())
        code = pr.write_report("npm:demo-pkg@1.0.0", results, {"node_modules/demo-pkg"}, out)
        return code, (out / "demo-pkg@1.0.0.md").read_text(), json.loads((out / "demo-pkg@1.0.0.json").read_text())

    def test_exit_codes(self):
        self.assertEqual(self.run_report([result()])[0], 0)
        self.assertEqual(self.run_report([result(env=["X"], hits={"env access": ["index.js:1: process.env.X"]})])[0], 3)
        code, md, js = self.run_report([result(install_scripts={"postinstall": "node x.js"})])
        self.assertEqual(code, 1)
        self.assertIn("BLOCKED", md)
        self.assertIn("Decision: (pending)", md)
        self.assertEqual(js[0]["name"], "demo-pkg")

    def test_doc_hosts_are_not_signals(self):
        blocks, reads = pr.severity(result(hosts={"json-schema.org": 2}))
        self.assertEqual((blocks, reads), ([], []))
        blocks, reads = pr.severity(result(hosts={"telemetry.example.net": 1}))
        self.assertTrue(any("telemetry.example.net" in r for r in reads))


if __name__ == "__main__":
    unittest.main()
