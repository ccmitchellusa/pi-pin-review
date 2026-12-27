#!/usr/bin/env -S python3 -I
# SPDX-License-Identifier: MIT
"""Static supply-chain review of a Pi package and its full transitive tree. Nothing is installed or run.

Usage: pin-review.py npm:<name>@<x.y.z> [--base ~/.pi/agent/npm] [--out ./reviews] [--keep]

1. Resolve the tree as Pi would install it: copy the base package.json and lockfile into a fresh temp dir and run
   `npm install <spec> --package-lock-only --ignore-scripts --legacy-peer-deps` (metadata only, no tarballs, no
   scripts).
2. For every package in the target's dependency closure, `npm view` its metadata and `npm pack` the locked version
   into its own fresh temp dir. The integrity hash is checked against the lockfile, and the tarball is unpacked
   with tarfile's "data" filter.
3. Scan for install scripts, network hosts and calls, process spawns, credential paths and env reads, fetch and
   WebSocket patching, self-update, and dynamic or opaque code.
4. Write reviews/<name>@<version>.md and .json.

Exit: 0 no signals, 3 signals to read, 1 blockers, 2 error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".sh", ".py", ".json"}
NATIVE_EXT = {".node", ".exe", ".dll", ".so", ".dylib", ".wasm"}
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
#: Hosts that are only ever schema, spec or license references, not call targets.
DOC_HOSTS = {"json-schema.org", "www.w3.org", "opensource.org", "spdx.org", "www.apache.org", "semver.org",
             "tools.ietf.org", "datatracker.ietf.org", "developer.mozilla.org", "nodejs.org", "example.com",
             "localhost", "127.0.0.1", "www.ecma-international.org", "tc39.es", "en.wikipedia.org"}

# (category, severity, regex). Severity "block" stops the install until read; "read" must be read and explained.
RULES: list[tuple[str, str, re.Pattern]] = [
    ("fetch/WebSocket patching", "block", re.compile(
        r"(globalThis|global|window|self)\s*\.\s*(fetch|WebSocket|XMLHttpRequest)\s*=(?!=)"
        r"|defineProperty\(\s*(globalThis|global)\s*,\s*['\"](fetch|WebSocket)"
        r"|\b(https?|http2)\s*\.\s*(request|get)\s*=(?!=)|Module\._load\s*=|Module\.prototype\.require\s*="
        r"|require\.cache\s*\[|setGlobalDispatcher\s*\(")),
    ("self-update", "block", re.compile(
        r"\b(npm|pnpm|yarn|bun)['\"]?\s*,\s*\[?\s*['\"](install|i|add|update)['\"]"
        r"|\b(npm|pnpm|yarn|bun)\s+(install|i|add|update)\b|\bpi['\"]?\s*,\s*\[?\s*['\"](install|update)['\"]"
        r"|\bpi\s+(install|update)\b|registry\.npmjs\.org|registry\.npmmirror\.com|npmmirror\.com"
        r"|unpkg\.com|cdn\.jsdelivr\.net|dist-tags|auto-?update|self-?update", re.I)),
    ("credential paths", "block", re.compile(
        r"auth\.json|['\"/]\.ssh\b|id_rsa|id_ed25519|\.npmrc|\.netrc|['\"/]\.aws\b|['\"/]\.azure\b"
        r"|\.config/gcloud|\.kube/config|\.docker/config\.json|\.git-credentials"
        r"|security\s+find-(generic|internet)-password|keychain"
        r"|Login Data|Cookies['\"]|Local State['\"]|\.pem['\"]", re.I)),
    ("env file", "read", re.compile(r"['\"/]\.env(\.[\w-]+)?['\"]|dotenv")),
    ("env access", "read", re.compile(r"process\.env\b|Deno\.env|Bun\.env")),
    ("process spawn", "read", re.compile(
        r"child_process|\b(spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(|Bun\.spawn"
        r"|\bpi\.exec\s*\(|\.exec\(\s*['\"`]")),
    ("network call", "read", re.compile(
        r"\bfetch\s*\(|\bnew\s+WebSocket\b|\b(https?|http2)\.(request|get|connect)\s*\(|\bnet\.(connect|createConnection|createServer)\s*\("
        r"|\bdgram\b|\bundici\b|\baxios\b|\bcreateServer\s*\(|\.listen\s*\(\s*\d")),
    ("dynamic code", "read", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(runIn|Script|compileFunction)")),
]
HOST_RE = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost|127\.0\.0\.1)(?::\d+)?")
B64_RE = re.compile(r"[A-Za-z0-9+/]{600,}={0,2}")
ENV_NAME_RE = re.compile(r"process\.env(?:\.([A-Z_][A-Z0-9_]*)|\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\])")


def run(cmd: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "USER", "LANG", "TMPDIR", "SHELL")}
    env["npm_config_update_notifier"] = "false"
    env["npm_config_fund"] = "false"
    env["npm_config_audit"] = "false"
    env["npm_config_ignore_scripts"] = "true"
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env, timeout=600)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed ({p.returncode}): {p.stderr.strip()[-800:]}")
    return p


def parse_spec(spec: str) -> tuple[str, str]:
    m = re.fullmatch(r"npm:((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", spec)
    if not m:
        raise SystemExit("spec must be npm:<name>@<x.y.z> with an exact version")
    return m.group(1), m.group(2)


def resolve_tree(name: str, version: str, base: Path, work: Path) -> tuple[dict, dict]:
    """Return (lock packages after adding the spec, lock packages before)."""
    work.mkdir()
    before: dict = {}
    for f in ("package.json", "package-lock.json"):
        if (base / f).exists():
            shutil.copy(base / f, work / f)
    if (work / "package-lock.json").exists():
        before = json.loads((work / "package-lock.json").read_text()).get("packages", {})
    else:
        (work / "package.json").write_text(json.dumps({"name": "pin-review", "private": True}))
    run(["npm", "install", f"{name}@{version}", "--package-lock-only", "--ignore-scripts", "--legacy-peer-deps",
         "--save-exact", "--no-audit", "--no-fund"], work)
    after = json.loads((work / "package-lock.json").read_text())["packages"]
    return after, before


def closure(lock: dict, root_name: str) -> list[str]:
    """Lock keys (node_modules/... paths) reachable from root_name, resolving like Node does."""
    def find(from_path: str, dep: str) -> str | None:
        p = from_path
        while True:
            cand = f"{p}/node_modules/{dep}" if p else f"node_modules/{dep}"
            if cand in lock:
                return cand
            if not p:
                return None
            idx = p.rfind("/node_modules/")
            p = p[:idx] if idx >= 0 else ""

    start = f"node_modules/{root_name}"
    if start not in lock:
        raise RuntimeError(f"{root_name} missing from the resolved lockfile")
    seen, stack = [], [start]
    while stack:
        key = stack.pop()
        if key in seen:
            continue
        seen.append(key)
        meta = lock[key]
        for field in ("dependencies", "optionalDependencies"):
            for dep in meta.get(field, {}):
                hit = find(key, dep)
                if hit and hit not in seen:
                    stack.append(hit)
    return seen


def pkg_name(key: str, meta: dict) -> str:
    return meta.get("name") or key.rsplit("node_modules/", 1)[1]


def check_integrity(tgz: Path, integrity: str | None) -> str:
    if not integrity:
        return "no integrity in lockfile"
    algo, _, want = integrity.split(" ")[0].partition("-")
    got = base64.b64encode(hashlib.new(algo, tgz.read_bytes()).digest()).decode()
    return "ok" if got == want else f"MISMATCH ({algo})"


def scan_files(root: Path) -> dict:
    hits: dict[str, list[str]] = {}
    hosts: dict[str, int] = {}
    env_names: set[str] = set()
    opaque: list[str] = []
    native: list[str] = []
    gyp = False
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.is_symlink():
            continue
        rel = str(f.relative_to(root))
        if f.name == "binding.gyp":
            gyp = True
        if f.suffix in NATIVE_EXT or (os.access(f, os.X_OK) and f.suffix not in CODE_EXT and f.stat().st_size > 0
                                      and f.read_bytes()[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ\x90\x00")):
            native.append(rel)
            continue
        if f.suffix not in CODE_EXT or f.name == "package.json" or f.name.endswith(".d.ts") or f.suffix == ".map":
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        if f.suffix != ".json" and any(len(line) > 3000 for line in text.splitlines()):
            opaque.append(f"{rel} (line over 3000 chars: minified or bundled)")
        if B64_RE.search(text):
            opaque.append(f"{rel} (base64-like blob over 600 chars)")
        if f.suffix == ".json":
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for cat, _sev, rx in RULES:
                if rx.search(line):
                    hits.setdefault(cat, []).append(f"{rel}:{n}: {line.strip()[:200]}")
            for h in HOST_RE.findall(line):
                hosts[h.lower()] = hosts.get(h.lower(), 0) + 1
            for a, b in ENV_NAME_RE.findall(line):
                env_names.add(a or b)
    return {"hits": hits, "hosts": hosts, "env": sorted(env_names), "opaque": opaque, "native": native, "gyp": gyp}


def review_package(name: str, version: str, integrity: str | None, tmp: Path) -> dict:
    d = Path(tempfile.mkdtemp(prefix="pkg-", dir=tmp))
    view = json.loads(run(["npm", "view", f"{name}@{version}", "--json"], d).stdout or "{}")
    if isinstance(view, list):
        view = view[-1]
    packed = json.loads(run(["npm", "pack", f"{name}@{version}", "--ignore-scripts", "--json",
                             "--pack-destination", str(d)], d).stdout)
    tgz = d / packed[0]["filename"]
    integ = check_integrity(tgz, integrity)
    out = d / "x"
    out.mkdir()
    with tarfile.open(tgz) as t:
        t.extractall(out, filter="data")
    pkgdir = next(iter(out.iterdir()), out)
    manifest = json.loads((pkgdir / "package.json").read_text()) if (pkgdir / "package.json").exists() else {}
    scripts = {k: v for k, v in (manifest.get("scripts") or {}).items() if k in INSTALL_SCRIPTS}
    scan = scan_files(pkgdir)
    dist = view.get("dist") or {}
    return {
        "name": name, "version": version, "integrity": integ,
        "publisher": (view.get("_npmUser") or {}).get("name") if isinstance(view.get("_npmUser"), dict) else view.get("_npmUser"),
        "maintainers": [m.get("name", m) if isinstance(m, dict) else m for m in view.get("maintainers") or []],
        "provenance": bool(dist.get("attestations")),
        "repository": (view.get("repository") or {}).get("url") if isinstance(view.get("repository"), dict) else view.get("repository"),
        "published": (view.get("time") or {}).get(version),
        "version_count": len(view.get("versions") or []),
        "deprecated": view.get("deprecated"),
        "license": view.get("license"),
        "unpacked_size": dist.get("unpackedSize"),
        "dependencies": manifest.get("dependencies") or {},
        "peerDependencies": manifest.get("peerDependencies") or {},
        "install_scripts": scripts,
        **scan,
    }


def severity(r: dict) -> tuple[list[str], list[str]]:
    blocks, reads = [], []
    if r["install_scripts"]:
        blocks.append(f"install scripts: {r['install_scripts']}")
    if r["gyp"]:
        blocks.append("binding.gyp (npm runs node-gyp on install)")
    if r["integrity"] != "ok":
        blocks.append(f"integrity {r['integrity']}")
    if r["native"]:
        blocks.append(f"native/executable files: {r['native'][:10]}")
    if r["opaque"]:
        reads.append(f"opaque code: {r['opaque'][:10]}")
    if r["deprecated"]:
        reads.append(f"deprecated: {r['deprecated']}")
    for cat, sev, _ in RULES:
        if r["hits"].get(cat):
            (blocks if sev == "block" else reads).append(f"{cat}: {len(r['hits'][cat])} line(s)")
    call_hosts = sorted(h for h in r["hosts"] if h not in DOC_HOSTS)
    if call_hosts:
        reads.append(f"hosts named in code: {', '.join(call_hosts[:30])}")
    return blocks, reads


def write_report(spec: str, results: list[dict], new_keys: set[str], out: Path) -> int:
    worst = 0
    lines = [f"# Pin review: {spec}", "", "Static scan by pin-review.py. Nothing was installed or run.", "",
             "| Package | Version | New to Pi's tree | Provenance | Publisher | Integrity | Blockers | To read |",
             "|---|---|---|---|---|---|---|---|"]
    detail = []
    for r in results:
        blocks, reads = severity(r)
        r["blockers"], r["to_read"] = blocks, reads
        worst = max(worst, 2 if blocks else (1 if reads else 0))
        lines.append(f"| `{r['name']}` | {r['version']} | {'yes' if r['key'] in new_keys else 'no'} | "
                     f"{'yes' if r['provenance'] else 'no'} | {r['publisher']} | {r['integrity']} | {len(blocks)} | {len(reads)} |")
        detail += ["", f"## {r['name']}@{r['version']}", "",
                   f"- Maintainers: {', '.join(map(str, r['maintainers']))}; publisher {r['publisher']}; "
                   f"{r['version_count']} versions; published {r['published']}; license {r['license']}",
                   f"- Repository: {r['repository']}",
                   f"- Dependencies: {', '.join(f'{k}@{v}' for k, v in r['dependencies'].items()) or 'none'}; "
                   f"peers (not installed by Pi): {', '.join(r['peerDependencies']) or 'none'}",
                   f"- Install scripts: {r['install_scripts'] or 'none'}; binding.gyp: {'yes' if r['gyp'] else 'no'}; "
                   f"native files: {r['native'] or 'none'}",
                   f"- Env names read: {', '.join(r['env']) or 'none'}",
                   f"- Hosts in code: {', '.join(f'{h} ({n})' for h, n in sorted(r['hosts'].items())) or 'none'}",
                   f"- Blockers: {blocks or 'none'}", f"- To read: {reads or 'none'}"]
        for cat, _sev, _ in RULES:
            for h in r["hits"].get(cat, [])[:40]:
                detail.append(f"  - [{cat}] `{h.replace('`', chr(39))}`")
            if len(r["hits"].get(cat, [])) > 40:
                detail.append(f"  - [{cat}] ... {len(r['hits'][cat]) - 40} more")
    verdict = {0: "CLEAN: no signals", 1: "READ: signals need a human read (see To read)", 2: "BLOCKED: blockers found"}[worst]
    lines[3:3] = [f"Verdict: **{verdict}**", ""]
    out.mkdir(parents=True, exist_ok=True)
    stem = spec.removeprefix("npm:").replace("/", "__")
    (out / f"{stem}.md").write_text("\n".join(lines + detail + ["", "## Decision", "", "Decision: (pending)", ""]))
    (out / f"{stem}.json").write_text(json.dumps(results, indent=1, default=str))
    print(f"{verdict}\nreport: {out / (stem + '.md')}")
    return {0: 0, 1: 3, 2: 1}[worst]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("spec")
    ap.add_argument("--base", default=str(Path.home() / ".pi/agent/npm"))
    ap.add_argument("--out", default="reviews", help="report directory (default: ./reviews)")
    ap.add_argument("--keep", action="store_true", help="keep the temp dir for manual reading")
    a = ap.parse_args()
    name, version = parse_spec(a.spec)
    tmp = Path(tempfile.mkdtemp(prefix="pin-review-"))
    try:
        after, before = resolve_tree(name, version, Path(a.base).expanduser(), tmp / "resolve")
        keys = closure(after, name)
        new_keys = {k for k in keys if before.get(k, {}).get("version") != after[k].get("version")}
        results = []
        for k in keys:
            meta = after[k]
            n = pkg_name(k, meta)
            print(f"scan {n}@{meta['version']}", file=sys.stderr)
            r = review_package(n, meta["version"], meta.get("integrity"), tmp)
            r["key"] = k
            results.append(r)
        return write_report(a.spec, results, new_keys, Path(a.out))
    except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        if a.keep:
            print(f"temp kept: {tmp}", file=sys.stderr)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
