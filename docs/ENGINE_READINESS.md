# Local engine readiness screen

The desktop **Engine readiness** page explicitly checks the current operator
configuration, configured component files and active signed IOC database. It
does not start an engine, run ADB, read a phone, infer with a model, download data,
change enrollment or create/replace a forensic case. No file path or command is
accepted from the webview. Existing store/configuration coordination locks are
used while checking; the signed store loader retains its existing private-root
permission checks.

The inventory covers ADB, Android posture, the IOC matcher/source, MVT, YARA,
YARA-X and ClamAV. A pinned AndroidQF 1.8.3 enrollment provides direct
property, settings, process, SELinux, service, mount, root-file path and Logcat
collection over USB.
Readiness marks its coverage partial. Saved
AndroidQF import accepts broader existing collections. This is the current
adapter/configuration inventory, not completion of every engine in the master
specification. Other enrolled sources remain visible on the Databases page.

## What the result means

The page distinguishes unconfigured entries, unsupported platforms, missing or
unreadable/unsafe files, invalid paths/pins, mismatched hashes and size limits.
Complete checked descriptors authenticate SHA-256 file bytes against enrolled
pins. Native metadata, expiry, rule formats and duplicate enrollments are checked
where applicable. The active IOC source is verified with the existing signature,
identity, license, hash and source-specific freshness policy; its payload digest,
version and metadata expiry are displayed when verification succeeds.

**Files verified** means only that the configured file hashes matched. It does
not establish runtime/library compatibility, valid model behavior, detection
quality or a successful phone scan. The Linux-only profiles remain unavailable
on unsupported hosts, and trusted-process posture has an explicit isolation
limitation. Age warnings and blocked signature/database checks remain distinct.
Existing investigation preflight is still required independently.

Checks run on explicit request, with one service operation at a time, a
20-second cooperative deadline, per-component size caps and a 1 GiB whole-file
reservation budget. Bytes are reserved before hashing, including failed reads;
growth cannot bypass the reservation. The signed IOC loader has its separate
bounded package checks. Kernel/filesystem stalls remain outside cooperative
deadline guarantees. Only file basenames and relevant public metadata/digests
reach the new UI; case keys and database contents do not.

Results show their observation time. A failed refresh retains the previous
dated result and displays a localized error. No background engine scans are
started by navigation. Case/report identity, files, configuration and the
latched integrity block remain unchanged. A verified file after restoration does
not clear that block. English, Russian, Chinese and Persian controls/statuses
are provided; technical names/hashes retain LTR isolation in Persian.

## Verification

Go tests cover matching/missing/changed/invalid/oversized files, non-executed
synthetic executable input, unchanged case and block state, active-operation
rejection, cancellation, unsupported platforms and signed-source key failures.
Browser cases cover all four languages, explicit no-argument checking, passive
hostile-looking metadata, retained results after failure and missing-backend
behavior. Axe checks run across the three themes; the Persian layout was
visually inspected. Full platform and browser regression results are recorded in
[VALIDATION.md](VALIDATION.md). No release package/ISO is implied by this screen.
