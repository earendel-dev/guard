# Linux Python isolation and signed IOC sessions

Current session profiles also pass the caller's enrolled interpreter pin through
to the final launch boundary and execute sealed Python/prlimit snapshots. Setup
and component copying share the worker wall deadline. See [SEALED_COMPONENTS.md](SEALED_COMPONENTS.md)
for descriptor checks, immutable copies and the explicit remaining host/runtime assumptions.

The Linux amd64 profile uses the distribution's `/usr/bin/bwrap`, `/usr/bin/prlimit` and resolved `/usr/bin/python3.x`. The operator pins helper/interpreter/module SHA-256 identities; existing baseline changes are not automatically trusted. The Linux launcher creates the profile only on first initialization and refuses an older configuration without it. Kernel or user-namespace denial fails closed. Windows posture analysis remains trusted first-party execution and reports OS isolation unavailable; the IOC path requires Linux isolation.

Bubblewrap creates user, mount, PID, network, IPC and UTS namespaces, drops capabilities, clears the environment, mounts only the interpreter, standard library, selected shared libraries and one reviewed script read-only, supplies minimal `/proc` and `/dev`, and grants an 8 MiB private `/tmp`. The root filesystem is read-only. A Core-owned architecture-checked seccomp filter denies fork/vfork/clone/clone3, further namespace changes and selected high-risk kernel interfaces. No shell or ADB executable is mounted. Prlimit hard-limits address space, CPU, open files, file size and core dumps. Killing the launcher destroys the isolated child session. The installed runtime and kernel remain trust assumptions; the profile is not a universal hostile-code or kernel-exploit guarantee.

Upstream policy reference: https://github.com/containers/bubblewrap. Reviewed installed helper: Ubuntu bubblewrap `0.9.0-1ubuntu0.3`, LGPL-2-or-later as recorded in its distribution copyright. Prlimit is supplied by the signed Ubuntu util-linux package. Distribution and dependency attestation remain separate from first-observed hash pinning.

Optional operator configuration uses an `ioc` object with `script`, `sha256` and `database`. The database registry contains `component`, `publisher`, `public_key` (base64 Ed25519 public key), `store_root`, `aging_hours`, `stale_hours`, and `expiry_hours`. The script is the reviewed `modules/ioc/analyze.py`. Each CLI-managed source uses its own update-store root. Enroll publisher keys through an independently reviewed channel; a key inside an intelligence package cannot enroll itself.

The signed payload schema is `{ "schema": 1, "source": { ... }, "bundle": { ... } }`. Source fields required by the current loader are `id`, `publisher`, `version`, `license`, `sha256`, and UTC `updated`. The source digest covers the exact embedded JSON bytes of `bundle`; authors must calculate it after choosing the final serialization. The outer signed metadata additionally hashes the entire payload. Source identity/license must match the enrolled component/publisher and signed metadata. The package's `signature_valid` and freshness windows are ignored; Core derives verification status and uses the local registry's policy.

Before acquisition the source is loaded and verified. Before analysis its expiry/freshness is rechecked. Expired, corrupt, missing, mismatched or unknown sources block IOC matching. Aging/stale sources keep a partial coverage record. The database snapshot, publisher signature, public registry/provenance and analysis result are sealed into the complete case. Changes to enrolled worker/helper/configuration/database-state files are included in the session file guard.

The worker supports simple STIX equality for DNS names, HTTP(S) URLs, installed
package names and original artifact SHA-256 values. Package matching uses the
installed-package field of the captured ADB package listing. Paths, installer
names and mentions in other artifacts are outside package-matching scope.
DNS matching accepts complete ASCII names and URL hostnames. It folds ASCII
case and an optional terminal dot. Domain fragments in URLs, addresses and
paths are excluded. A URL match uses the original full text token. Hash
matching uses Core's digest of acquired bytes. It accepts literal SHA-256
equality in both the quoted STIX field and the `file:hashes.sha256` form in
the [MVT public catalog](https://github.com/mvt-project/mvt-indicators/blob/main/indicators.yaml).

Revoked, expired and future indicators count as inactive. A malformed or
unsupported indicator is counted separately from a supported pattern with
missing or partially parsed input. Those gaps and bundles with zero active
supported indicators leave the check partial. Findings have distinct
evidence-linked identifiers. A text match can occur in a benign reference.
It establishes neither a connection nor an infection. The absence of matches
cannot rule out spyware. Guard ships without a populated IOC database.

The bundled matcher records typed installed-package matches in its
analysis output. When the separately captured enabled accessibility services
setting includes a service from the same package, Core adds a corroborating
configuration reference to the exact package finding. The report has both
original artifact hashes, the accessibility acquisition time when available and
the posture analysis reference. The configured component is evidence about
the setting at acquisition. Execution, misuse and infection remain unassessed.
The prior reviewed v0.3 and v0.5 workers retain exact-match classification
when an operator still has one explicitly pinned.

The worker is pinned. On protected Linux, `guard-cli -command refresh-ioc-worker
-config PRIVATE_CONFIG` verifies the enrolled worker, runs an isolated fixture
against the reviewed bundled candidate and updates its path and SHA-256 pin.
The database registry is retained. Guard records the worker pin in new case
provenance. Historical signed case records retain their original bytes.

Mandatory local verification: `GUARD_REQUIRE_SANDBOX=1 GUARD_TEST_PYTHON=/usr/bin/python3 go test -race ./core/process ./core/modules ./core/investigation`. The same boundary probes passed under an ordinary WSL user. CI has a separate mandatory Linux isolation job; generic tests may report an environment-related sandbox skip rather than inventing success.

## Comparing the reviewed mobile catalog with public repositories

On a connected maintainer machine run `python3 tools/check_mobile_catalog.py`.
This explicit operation contacts GitHub for public commits, the MVT index
and all 20 pinned STIX paths. It has no case, key or profile arguments.
MATCHES_REVIEW indicates identical upstream content at the observed commits.
A changed commit, index or file requires review. An unavailable response
leaves the comparison failed. Neither result authorizes installation.
The ordinary scanner and report viewer never invoke this tool.

A signed review records when the catalog was examined. Indicator age uses
the oldest collection update. The displayed range covers the latest indicator
modification in each collection, with dates in UTC. Rechecking identical
bytes cannot extend the signature deadline or renew a historical indicator.

Scheduled channel maintenance records a successful source comparison in
`engine-maintenance-last.json`. IOC and MVT reports may show its UTC time
for 48 hours. The active signed review must agree on sequence, collection
count and a SHA-256 digest of the sorted repository, revision and file hash
records. A changed index, moved commit, changed file, failed lookup or old
receipt cannot supply that timestamp. The local receipt is informational.
No trust or freshness decision uses it. This also applies to offline replay.

For Android captures the IOC worker compares file name and path rules
against validated APK source fields, explicit path fields in package
details and log references. The matcher recognizes standalone log tokens
and a bounded list of typed file, email, bundle and profile fields. It
ignores arbitrary key-value pairs and URL query fragments. A reported path
cannot verify file contents or the entire filesystem. Only the installed
package field can identify a package. Mail, profile and log observations
retain partial coverage.

The optional `--files-only` mode compares the named public branches
without a commit lookup. FILES_MATCH_ONLY establishes byte equality for
the individual responses. It cannot establish commit identity or that
all responses came from one revision. Do not use it to approve a signer.
