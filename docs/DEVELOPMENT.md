# Operator configuration

Start with the [development build](DEVELOPMENT_BUILD.md). A storage-only workspace can open without an enrolled device or scanner.

Create a local JSON operator configuration outside tracked source. Use absolute paths and independently verified SHA-256 values. Pin `adb`, `adb_sha256`, `python`, `python_sha256`, `posture_script`, `posture_sha256`, `evidence_root`, and `key_root`. Encryption keys must be outside the evidence root. Core restricts evidence and key directory ACLs to the current owner and SYSTEM on Windows and mode 0700 on Linux. This does not protect against an administrator or compromised kernel.

Set the GUARD_CONFIG environment variable to the absolute path of the operator configuration before launch. See [isolation](ISOLATION_AND_IOC.md), [readiness](ENGINE_READINESS.md) and [validation](VALIDATION.md).
