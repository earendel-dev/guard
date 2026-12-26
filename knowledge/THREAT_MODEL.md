# Threat model

Treat phone output, archives, filenames, database descriptions, recovered messages and engine output as untrusted data. Anticipate shell injection, path traversal, output flooding, parser crashes, missing evidence, corrupted intelligence, forged manifests, rollback, malicious local plugins and host compromise. Security boundaries include the immutable broker, IPC validation, bounded child processes, sealed evidence and signed inventories.

An administrator, compromised kernel/hypervisor, malicious Python runtime dependency or substituted owner baseline can defeat in-process checks. Self-generated case signing keys prove consistency and owner-key continuity, not independent trust in the host. Advanced spyware, firmware, baseband and cloud compromise may be outside acquisition scope.
