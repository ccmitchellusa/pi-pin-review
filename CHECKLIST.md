# Pi package pin review

Run this review before every `pi install` of a new package and before every version bump. No package goes into
`~/.pi/agent/settings.json` or `~/.pi/agent/npm/package.json` without a review file for the exact version.

## Steps

1. Pick the exact version. Never install a range or `latest`.
2. Run the scanner, at low priority if the machine is busy:

   ```sh
   nice -n 10 python3 -I pin-review.py npm:<name>@<x.y.z> --out ./reviews
   ```

   The scanner resolves the tree with `npm install --package-lock-only --ignore-scripts --legacy-peer-deps`
   against a copy of Pi's own `package.json` and lockfile (`--base`, default `~/.pi/agent/npm`), the same peer
   handling Pi uses. It then fetches every package in the tree with `npm pack` into a fresh temp directory and
   checks its integrity hash against the lockfile. Nothing is installed and no package script runs. It writes
   `reviews/<name>@<version>.md` and `.json`.
3. Read the report. Exit code 0 means no signal was found, 3 means there are lines to read, and 1 means a
   blocker. Code 2 is a scanner error.
4. Work through the checklist below for the package and for every transitive dependency the report lists as new.
5. Record the decision at the end of the review file: `Decision: install` or `Decision: skip`, with a reason and
   the date.
6. Install with `pi install npm:<name>@<x.y.z>`. Then check that `~/.pi/agent/npm/package.json` has the exact
   version with no `^` or `~`. Fix it if needed, and check that `package-lock.json` matches the review.
7. Keep the review file under version control, wherever you keep your machine's configuration.

## Checklist

Each item is either clear, or it is read and explained in the review file.

- [ ] **Provenance and maintainer.** Note who published the version (`_npmUser`), the maintainers list, and
      whether the version has npm provenance (a `dist.attestations` entry). Check that the repository URL matches
      the publisher, and look for look-alike names: a name one character away from a well-known package, or the
      same name without its scope. Treat an unusually high release count, such as thousands of versions in
      weeks, as a red flag.
- [ ] **Install scripts.** Look for `preinstall`, `install` or `postinstall` in any package in the tree, and for a
      `binding.gyp`, which makes npm run `node-gyp` on its own. Pi runs `npm install` without `--ignore-scripts`,
      so these would run. Any of them blocks the install until it has been read line by line.
- [ ] **Network hosts.** List every host named in code and every call to `fetch`, `http(s).request`, `net`,
      `WebSocket`, `undici` or `axios`. Every host must have a reason that fits what the package is for.
- [ ] **Process spawns.** Read every `child_process` call, plus `spawn`, `exec`, `execFile`, `fork` and `pi.exec`.
      Write down which command runs and where its arguments come from.
- [ ] **Credential paths and environment.** Look for reads of `auth.json`, `~/.ssh`, `.npmrc`, `.netrc`, `.aws`,
      `.env*`, cloud CLI config directories, the keychain and browser cookie stores, and for any `process.env`
      access. An env read that is not a named, documented setting is a blocker.
- [ ] **fetch and WebSocket patching.** Look for assignment to `globalThis.fetch`, `global.fetch`, `WebSocket`, or
      `http.request`, and for `Module._load` or `require.cache` hooks. Any of these blocks the install, because
      it puts every provider request, Authorization header included, through the package.
- [ ] **Self-update.** Look for code that runs `npm install` or `pi install`, calls the registry or a CDN
      (`registry.npmjs.org`, `unpkg`, `jsdelivr`, `npmmirror`), polls `dist-tags`, or downloads binaries at run
      time. Any of these blocks the install, because updates would then bypass this review.
- [ ] **Dynamic and opaque code.** Look for `eval`, `new Function`, `vm.run*`, minified or obfuscated bundles, long
      base64 blobs, and native `.node` or executable files. Opaque code that cannot be read counts as a blocker.
- [ ] **Transitive dependencies read.** The report covers every package in the resolved tree. A package already
      in Pi's lockfile at the same version, with a review on file, may be cited instead of re-read.

## On a version bump

Run the full review again for the new version, then diff it against the previous review file. Read every new
signal, every new dependency and every change of maintainer or loss of provenance.

## Rollback

Before each change to Pi's config, keep a dated backup (`settings.json.bak-<date>` and
`npm/package.json.bak-<date>`). To roll back a package, use `pi remove npm:<name>` or restore both backups, then
run `npm ci` in `~/.pi/agent/npm`.
