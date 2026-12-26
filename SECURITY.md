# Security policy

This development alpha is not validated for operational journalist devices. Do not use it as proof a phone or host is uncompromised. Report vulnerabilities privately to the repository owner through an existing trusted channel. Never attach live forensic evidence, access tokens, private keys or identifying case data to issues.

Core policy is fail-closed and not overridable by administrator roles. A compromised host, administrator or kernel can defeat application controls. The enrolled Linux Python profile enforces the documented namespace/seccomp/rlimit boundary; equivalent isolation for external MVT/YARA/ClamAV tools and Windows is not implemented. Read knowledge/THREAT_MODEL.md and knowledge/KNOWN_LIMITATIONS.md before sensitive use.
