# Verified component snapshots

Linux amd64 session workers now execute sealed snapshots of the enrolled YARA,
ClamAV, Python interpreter and prlimit bytes. Local inference uses the same
descriptor-checked reader for its executable, model and prlimit. Rules and the
optional MVT dependency archive share this reader. These workers no longer
reopen those executable component paths inside bubblewrap after a separate hash
check. This applies to the session sandbox profiles, not every legacy process
adapter or the read-only ADB broker.

## Verification boundary

`integrity.CopyVerified` requires a canonical lowercase SHA-256 pin and a complete
file budget. It checks a regular file's identity, size, permissions and modification
time against the actual opened descriptor, streams at most 64 KiB per read into
private storage, and checks complete size, digest, descriptor and pathname again.
Linux opens refuse final symlinks and use nonblocking mode to avoid waiting on a
raced FIFO. Windows checked reads retain their existing reparse-point and long-path
handling. Cancellation is checked before opening, between reads and after copying.
No file prefix or sampling can satisfy a complete digest.

An unsuccessful copy can leave an untrusted prefix in its destination. The API
documents this explicitly; the sandbox caller closes and discards the private
memfd on every failure. Only a successful complete copy is rewound, kernel-sealed
against writing/growth/shrinkage/seal removal, and passed to bubblewrap. Worker
executables are mounted read-only with owner read/execute permissions (0500).
The process API receives the original caller-enrolled interpreter digest rather
than accepting a newly observed current interpreter as trusted. Existing private
operator configuration fields do not change.

Component caps remain 64 MiB per executable/helper, 256 MiB per model/database,
128 MiB per MVT archive and 512 MiB for combined ClamAV databases. Python's wall
deadline now includes sandbox setup and component copying. Native and local-model
deadlines already include setup. No ordinary-process fallback, network access,
additional worker/thread creation or phone operation was added.

Native admission adds 256 MiB for the two bounded executable snapshots and their
bubblewrap data-mount copies. Per-worker scheduling estimates are now 1,104 MiB
plus input for YARA and 3,008 MiB plus input for ClamAV. Local inference reserves
2,560 MiB plus the scheduler's separate Core reserve, covering the address-space
ceiling, bounded snapshots/data-mount copies, scratch and diagnostic headroom.
These are conservative admission estimates, not aggregate kernel-enforced cgroups.

## Verification and limits

`TestVerifiedCopyCompleteAndRejectedInputs` covers exact complete binary bytes,
canonical provenance and bounds. `TestVerifiedCopyCancellationAndWriterFailure`
covers cancellation during copying, no new read after cancellation, destination
errors and short writes. `TestVerifiedCopyRejectsChangesDuringCopy` replaces a
pathname with identical bytes, changes timestamps and grows the opened source
during copying; none publishes a verified sample. The existing
`TestRacedFIFOIsRejectedWithoutBlocking` tests the shared inspection/open boundary.

Linux tests retain original bytes after changing/deleting their host file, inspect
all required kernel seals and reject write/resize attempts, links, FIFOs, directories,
wrong hashes, oversized and cancelled components. Actual Python namespace probes
check both executable digests, 0500 modes and denied writes inside the sandbox.
Wrong interpreter and native scanner pins cannot produce worker output. Mandatory
actual MVT, YARA, ClamAV, saved-iOS and local-model tests remain separate from these
synthetic boundary tests.

This does not authenticate the kernel, filesystem, installed runtime libraries,
Python standard-library tree, ClamAV certificate or the host bubblewrap launcher.
Bubblewrap itself is still digest-checked and then executed by host path; its
pathname/AppArmor/setuid launch policy has not been replaced with memfd execution.
Libraries and the Python standard library retain explicit read-only host mounts.
A compromised privileged host can defeat observations. Cancellation cannot interrupt
a stalled kernel/filesystem operation. First-observed pins are not publisher
attestation. Full independent host trust, complete runtime-closure attestation,
continuous offline monitoring and equivalent Windows execution isolation remain
open requirements.
