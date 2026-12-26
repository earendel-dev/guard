# Requirements

The [specification](../GUARD_MASTER_TECHNICAL_SPEC_REVISED.md) defines the
stages and acceptance items in section 43. These project assessments describe
the scope evaluated. They do not certify this build, a phone or a detection
rate. A partial item counts for half a point.

| Stage | Verified | Partial | Open | Overall progress |
|---|---|---|---|---|
| 0. Scope and safety | 6 | 0 | 0 | |
| 1. Cases and evidence | 6 | 1 | 0 | |
| 2. Android | 4 | 2 | 0 | |
| 3. Detection | 5 | 2 | 0 | |
| 4. iOS | 3 | 1 | 1 | |
| 5. Validation and reporting | 4 | 1 | 1 | |
| 6. Production trust and packaging | 1 | 5 | 0 | |
| 7. Usability | 0 | 2 | 0 | |
| **Total** | **29** | **14** | **2** | **36 of 45 points, about 80%** |

| Acceptance item | State |
|---|---|
| 0.1 Product scope and threat model | Verified |
| 0.2 Zero Destructive Operations and consent | Verified |
| 0.3 Case and evidence schemas | Verified |
| 0.4 Result states and report language | Verified |
| 0.5 Requirement-to-test traceability | Verified |
| 0.6 Current status and limitations | Verified |
| 1.1 Case lifecycle | Verified |
| 1.2 Original-artifact preservation | Verified |
| 1.3 Hashes and signed inventory | Verified |
| 1.4 Encrypted case storage | Verified |
| 1.5 Tamper-evident audit | Verified |
| 1.6 Safe import and complete case export | Verified |
| 1.7 Partial-result preservation | Partial |
| 2.1 Android device identification | Verified |
| 2.2 Fixed ADB read allowlist | Verified |
| 2.3 Consent and side-effect explanations | Verified |
| 2.4 AndroidQF adapter review and validation | Partial |
| 2.5 Supported metadata and artifact acquisition | Verified |
| 2.6 Device and OS compatibility matrix | Partial |
| 3.1 MVT for supported inputs | Verified |
| 3.2 Verified IOC matching | Verified |
| 3.3 YARA and YARA-X for supported artifacts | Verified |
| 3.4 Scoped generic ClamAV scanning | Verified |
| 3.5 Application and configuration analysis | Partial |
| 3.6 Provenance and false-positive handling | Partial |
| 3.7 Reproducible positive and negative fixtures | Verified |
| 4.1 Backup import and preservation | Verified |
| 4.2 Supported MVT iOS analysis | Verified |
| 4.3 Sysdiagnose and diagnostic archives | Verified |
| 4.4 Encrypted or unsupported inputs | Partial |
| 4.5 Compatibility on physical Apple devices | Open |
| 5.1 Real-device matrix | Partial |
| 5.2 Detection validation records | Verified |
| 5.3 Coverage and missing-check reporting | Verified |
| 5.4 Case-pinned reports | Verified |
| 5.5 Full encrypted export | Verified |
| 5.6 Independent review of detection claims | Open |
| 6.1 Minimal host readiness | Verified |
| 6.2 Guard self-integrity | Partial |
| 6.3 Signed app, tool and rule updates | Partial |
| 6.4 Linux production packaging | Partial |
| 6.5 Verified Live USB | Partial |
| 6.6 SBOM, provenance, signatures and release tests | Partial |
| 7.1 Complete safety-critical localization | Partial |
| 7.2 Accessibility and human factors | Partial |
