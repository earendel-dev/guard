# Runnable local development build

This directory is a local development build, **ALPHA / NOT FOR PRODUCTION**.
It is not a qualified release or a new Alpha/Live ISO. Do not use sensitive phone
evidence to qualify it.

Windows/WSL2 builds are engineering and
synthetic-test environments only. Windows-hosted containers/VMs are excluded as
an operational alternative to independent Linux/Live boot. A compromised host
can observe guest work; these development launchers do not establish host trust.

## Build from source

With verified Go, Node/npm and Python on PATH, run from the checkout:

```sh
python3 tools/build_development.py --install-ui
```

On Windows use `py -3` instead of `python3`. `--install-ui` explicitly restores
the lockfile with npm lifecycle scripts disabled. Omit it on later builds when
dependencies are already installed. The build always compiles the current UI,
verifies Go modules, and builds the desktop and CLI for the current OS. Linux
requires GTK 3, WebKitGTK 4.1 development packages and pkg-config. Large saved-copy analysis uses FUSE 3. Windows needs
WebView2 at runtime. WSL2 can use WSLg for the native Linux desktop.

The command prints a fresh ignored `work/development-<platform>-<unique>` folder.
It never replaces a running binary or an older build. Failures retain their
partial directory and return a nonzero exit code. Only binaries, a fixed
launcher, this guide, the project license and a local hash receipt are copied;
no cases, keys, operator settings, engines, databases or model are bundled.
The receipt records source commit, dirty state and output hashes. It is unsigned
and is not a release signature, complete SBOM or independent build attestation.

## Verify a separately signed engineering artifact set

Use the publisher's Ed25519 key fingerprint obtained through a separately
trusted channel. The fingerprint is the SHA-256 of the 32-byte raw public
key. The verifier compares it with `release.pub` and checks the signed
inventory, every listed file and the `SHA256SUMS` list.

```sh
python3 tools/sign_artifacts.py /absolute/artifacts --verify \
  --trusted-fingerprint PUBLISHER_KEY_SHA256
```

Use `--check-consistency` for a local signature and hash check with the
bundled key. This mode cannot establish publisher identity. These signed
sets retain their engineering qualification and require a separate review
before distribution or use.

## Start the desktop

Use `launch.sh` on Linux/WSLg or double-click `Launch guard.cmd` on Windows.
Under WSLg, the Linux launcher selects software drawing to handle unavailable
DRI3 acceleration. This applies to the desktop UI. Python and native analysis
retain their configured isolation. JavaScriptCore may print its signal-handler
notice during startup.
Launching requires neither Node nor Python. The launchers make no downloads and
do not contact a phone. They initialize a **storage-only** workspace through the
bundled CLI, then open the native desktop with that configuration.

The stable default workspace is `guard/Development` under the owner's OS
configuration directory (`~/.config` on ordinary Linux, `%APPDATA%` on Windows).
It contains `config.json`, with future encrypted cases in `cases` and owner keys
in a separate sibling `keys` directory. Keep the workspace on owner-controlled
encrypted storage. WSL2 is controlled by its Windows host; it is not independent
host attestation. Linux permissions or Windows ACLs do not defeat an administrator.

Saved-case opening, complete encrypted export and explicitly consented opaque
backup preservation/reconstruction are available. The UI identifies this scope.
Device and analyzer enrollment is empty: missing engines remain NOT_CONFIGURED,
UNSUPPORTED or NOT_RUN, rather than successful. No spyware safety verdict follows.
Use the readiness page to inspect the current enrollment without executing tools.

Set `GUARD_CONFIG` to an absolute, independently reviewed operator JSON path
before launching to use existing tools. The launcher then skips initialization;
an invalid explicit configuration fails visibly without a fresh-workspace fallback.
See the source checkout's `docs/DEVELOPMENT.md` for component pinning and isolation.

A reviewed profile with only pinned ADB can run the allowlisted Android metadata
checks. If the posture analyzer is omitted, the report marks it and its isolation
check as `NOT_RUN` and remains inconclusive. A partially enrolled analyzer is
reported as a configuration error before ADB access. Existing integrity stops
still require independent review.

## Preserve existing state

Rebuilds reuse the same default workspace. Initialization never rewrites an
existing configuration, changes component pins or removes an integrity stop.
A stopped workspace still opens for case inspection. A missing configuration in
a nonempty workspace, malformed settings, filesystem links or incompatible path
types are rejected with original files retained. There is no automatic repair.
The setup checks assume an ordinary owner-controlled filesystem, not an actively
hostile kernel or concurrent privileged directory replacement.

For a deliberately selected **new empty** directory on encrypted storage:

```sh
./guard-cli -command init-workspace -workspace /absolute/private/new-workspace
export GUARD_CONFIG=/absolute/private/new-workspace/config.json
./launch.sh
```

Keep the original stopped workspace and its records; choosing another directory
does not restore trust in the computer. Existing configurations may be reviewed
manually for later enrollment; initialization never verifies their tool pins or
claims they are ready. Application preflight remains mandatory.
