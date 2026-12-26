# Known limitations
The report explains common coverage gaps and engine errors in the selected
language. **Technical details** retains the original diagnosis for review.
Unrecognized diagnostics and original evidence text keep their source wording.
OS event monitoring, process-tree hard resource limits, append-only remote audit
anchoring, interrupted case recovery and desktop key-copy controls are
incomplete. Live ISO construction and VM boot establish virtual hardware
coverage. Physical hardware and Secure Boot compatibility require separate
validation. See the [validation guide](../docs/VALIDATION.md).

External engine execution now requires a Linux network namespace and refuses a network-enabled fallback. On ordinary users without namespace permissions it is blocked; no Windows engine isolation fallback is implemented. The Live edition currently ships minimal firmware and no fully provisioned offline malware signature/IOC collection. Optional MVT remains separately installed; the default metadata session does not invoke it against a fabricated AndroidQF acquisition.

Guard checks supported saved iPhone and iPad backups and compatible filesystem
exports with isolated MVT. The signed report records whether the complete input
or a supported subset was analyzed. Guard can unlock a supported encrypted
logical backup using its owner-supplied password. Raw image checks cover
regular files from supported filesystems. Encrypted raw volumes, F2FS, legacy
backups and physical Apple compatibility remain open.
iOS input scope

The Python sandbox is Linux amd64/distribution-Python-specific, disallows child processes/threads, and relies on a trusted kernel, installed standard library and selected runtime libraries. It is not a proof against kernel vulnerabilities or runtime supply-chain compromise. IOC matching requires that profile; Windows can install/verify a signed data blob but cannot run this IOC worker through an ordinary-process fallback. The offline store does not defend against replacement of the entire host and its local rollback ledger by an older snapshot; external monotonic anchoring and full TUF roles are not implemented.

Guard checks selected components during live and supported offline workflows, with a 128-file/1 GiB-pass budget and bounded Linux file notifications. Coverage cannot exclude injected code, unobserved transient changes or privileged host control. The integrity stop persists for the configured operator profile when its marker can be written; saved-case inspection and export remain available. Independent review remains necessary. See the persistent stop and offline runtime integrity.
