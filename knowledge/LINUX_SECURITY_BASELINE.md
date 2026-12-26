# Linux baseline

Initial baseline is Ubuntu 24.04 LTS amd64 from signature-verified archive metadata. Desktop uses GTK3/WebKitGTK 4.1. Live squashfs is read-only with an ephemeral overlay; internal drives are not automatically mounted by guard. No physical disk-writing installer is provided. The Live image must be independently verified before sensitive use. Kernel signatures, IMA/EVM, TPM attestation, full security telemetry and physical USB/Secure Boot validation remain separate gates.
