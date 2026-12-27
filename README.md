# pi-pin-review

A static supply-chain review for npm packages before you install them into the
[Pi coding agent](https://pi.dev) (`pi install npm:<name>@<version>`). Pi extensions run in-process with
access to your model credentials and your files, so each one deserves a read first. This tool does the
mechanical part, and `CHECKLIST.md` covers the human part.

## What it does

`pin-review.py npm:<name>@<x.y.z>`:

1. Resolves the dependency tree as Pi would install it, by copying Pi's `package.json` and lockfile (`--base`,
   default `~/.pi/agent/npm`) into a temp dir and running
   `npm install <spec> --package-lock-only --ignore-scripts --legacy-peer-deps`. This fetches metadata only:
   no tarballs, no scripts.
2. For every package in the target's closure, runs `npm view` and `npm pack` (with `--ignore-scripts`) into a
   fresh temp dir, checks the tarball against the lockfile's integrity hash, and unpacks it with Python's
   `tarfile` `data` filter.
3. Scans the files for install scripts and `binding.gyp`, native binaries, hosts named in code, network calls,
   process spawns, credential paths, environment reads, `fetch`/`WebSocket`/`require` patching, self-update
   logic, `eval`/`new Function`/`vm`, minified bundles and long base64 blobs.
4. Writes `reviews/<name>@<version>.md` (a table, then per-package detail and every matching line) and `.json`.

Exit codes: `0` no signal, `3` signals to read, `1` blockers, `2` scanner error.

## Install and use

Requirements: Python 3.12 or later (for the `tarfile` data filter) and `npm` on `PATH`. No Python
dependencies.

```sh
python3 -I pin-review.py npm:<name>@<x.y.z> [--base ~/.pi/agent/npm] [--out ./reviews] [--keep]
```

`--keep` leaves the unpacked packages in the temp dir for reading by hand. Then work through
[`CHECKLIST.md`](CHECKLIST.md) and record your decision in the review file.

## Security model and limitations

- **Nothing is installed or executed.** Resolution uses `--package-lock-only --ignore-scripts`, tarballs are
  fetched with `npm pack --ignore-scripts`, and extraction uses the `data` filter, which rejects absolute paths,
  traversal and special files. npm itself still runs and talks to your configured registry. That is the
  tool's only network use, and it inherits your npm configuration (registry, auth) from `HOME`.
- **It is a grep, not an analyser.** The rules are line-based regular expressions. Obfuscated code, code built
  at run time, or a payload split across lines can evade them. That is why opaque code (minified bundles,
  base64 blobs, native files) is flagged on its own, and why the checklist asks for a human read of every
  signal. A clean report means "nothing matched", not "safe".
- **It reviews one version.** Anything the package downloads or loads at run time from elsewhere is not in
  the tarball. The self-update and network rules exist to surface that, but cannot prove its absence.
- **The base lockfile matters.** Reviewing against a base that differs from the Pi install you will actually
  change can give a different tree. Point `--base` at the directory Pi installs into.

## Tests

```sh
npm test    # or: python3 -I -m unittest discover -s test -p 'test_*.py'
```

The tests use invented packages in temp dirs. They need neither npm nor a network.

## License

MIT. See `LICENSE`.
