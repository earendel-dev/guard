# GUARD

# MASTER TECHNICAL SPECIFICATION --- REVISED SCOPE

## Focused Mobile Forensics and Targeted-Spyware Assessment for Journalists

**Project:** Guard\
**Specification version:** 0.2.0-draft\
**Release channel:** Alpha\
**Repository visibility:** Public\
**Primary users:** Investigative journalists, human-rights defenders,
activists, security researchers and qualified digital-forensics
practitioners\
**Primary production environment:** A separately verified Linux
workstation or Linux Live USB\
**Development environment:** Windows 11 + WSL2 may be used for
development and controlled testing\
**Core implementation stack:** Go, Python, Wails, React and TypeScript,
subject to documented architecture decisions\
**UI languages:** English, Simplified Chinese, Russian and Persian

> **Status disclaimer:** This document defines intended product scope
> and acceptance requirements. It does not certify that any requirement
> is implemented, tested, or effective. Actual implementation and
> validation status must be maintained separately in
> `knowledge/REQUIREMENTS.md` and test reports.

------------------------------------------------------------------------

# PART I --- PRODUCT MISSION AND SCOPE

## 1. Mission

Guard is a focused, host-side mobile forensic assessment tool intended
to help journalists and other high-risk people identify **available
forensic signs of targeted surveillance, commercial spyware,
stalkerware, malicious applications and device compromise** on Android
and iOS devices.

Guard must prioritize:

1.  Safe and accurately documented acquisition of available
    mobile-device artifacts.
2.  Preservation and integrity of acquired evidence.
3.  Detection based on verified forensic methods and well-sourced threat
    indicators.
4.  Testing on real, supported Android and iOS devices.
5.  Honest reporting of coverage, uncertainty, false-positive risk and
    technical limitations.
6.  Practical safety guidance for people who may face targeted
    surveillance.

Guard is **not** intended to become a general-purpose secure operating
system, endpoint-detection-and-response platform, desktop antivirus
suite, universal digital-forensics workstation or general AI analysis
platform.

The product's success is measured by the quality, reproducibility and
validation of its mobile-device assessment---not by the number of
modules, tools, dashboards, AI features or host-monitoring checks.

A small set of well-tested detection methods is preferable to a large
collection of unvalidated integrations.

## 2. Primary product outcome

For each investigation, Guard must produce a verifiable case containing:

-   The device and acquisition method, to the extent known.
-   The exact artifacts acquired and their provenance.
-   The checks that were run, not run, blocked, unavailable or failed.
-   The tools, versions, rules and intelligence sources used.
-   Findings with links to the underlying evidence.
-   Integrity information for acquired artifacts and the case inventory.
-   Host and Guard integrity observations within their explicitly
    documented scope.
-   A clear statement of limitations and safe next steps.

Guard must not promise to identify every spyware infection. In
particular, it must never claim that a negative result proves the
absence of Pegasus, Predator or other advanced spyware.

## 3. Scope boundaries

### 3.1 In scope for the core product

-   Rootless Android assessment using documented, consent-based
    acquisition methods.
-   Non-jailbroken iOS assessment using supported backups, sysdiagnose
    and other available diagnostic material.
-   Import and analysis of user-provided diagnostic artifacts.
-   Integration of selected, independently reviewed mobile-forensics
    tools.
-   Verified IOC and forensic-indicator matching.
-   Application, permission, configuration and persistence-artifact
    analysis where the operating system exposes the relevant data.
-   Evidence preservation, case encryption, integrity verification and
    complete case export.
-   A clear investigation workflow and understandable reports.
-   Offline operation and authenticated offline intelligence updates.
-   Minimal host-readiness and Guard self-integrity checks needed to
    explain the trust limitations of an investigation.

### 3.2 Not a core product responsibility

The following are not required for the core mobile assessment release:

-   Full endpoint protection or EDR for Windows or Linux.
-   Comprehensive continuous surveillance of every host process, driver,
    service, account and network connection.
-   A general-purpose Linux distribution with its own broad
    security-management stack.
-   A plugin ecosystem designed to support 100 or more modules.
-   A universal disk, memory, network and firmware forensic suite.
-   Mandatory AI analysis of every case.
-   Mandatory external AI-provider integration.
-   A fixed target of three to five antivirus products.
-   Automatic installation of every candidate forensic tool or every
    public intelligence feed.
-   Commercial mobile-forensics product integration.
-   A complex adaptive scheduler with multiple user-facing performance
    modes.

These may be evaluated as optional extensions only when a concrete
investigation need, validated input source and maintenance owner exist.

## 4. Product principles

The following principles are mandatory:

1.  Human safety takes priority over diagnostic results.
2.  No destructive operation may be initiated by Guard.
3.  Read-only acquisition is the default.
4.  Original evidence must never be silently modified, deleted,
    quarantined or rewritten.
5.  Root access, bootloader unlocking and jailbreaking must not be
    required or recommended.
6.  No firmware flashing, factory reset, device wipe or automatic
    application removal.
7.  No arbitrary shell or ADB command entry in the normal user
    interface.
8.  Every acquisition method must document its permissions, side effects
    and limitations.
9.  Missing checks must never be represented as successful checks.
10. A negative scan must never be represented as proof that spyware is
    absent.
11. Independent detection methods should be combined where they can
    inspect relevant evidence; tool count alone is not a quality
    measure.
12. Third-party tools, rules and intelligence sources must have reviewed
    provenance and licensing.
13. Evidence and case data must not be uploaded automatically.
14. Security-relevant operations must be auditable without logging
    unnecessary sensitive content.
15. Every security and detection claim must be supported by reproducible
    verification evidence.
16. The application must preserve partial results when a check fails or
    is cancelled.
17. The specification must distinguish intended requirements from
    implemented and validated capabilities.

------------------------------------------------------------------------

# PART II --- USER SAFETY AND DEVICE-SAFETY INVARIANTS

## 5. Zero Destructive Operations

Guard must not expose an application-controlled path for destructive
operations on an investigated device.

Prohibited operations include:

-   Factory reset, wiping or user-data deletion.
-   Firmware flashing or partition modification.
-   Bootloader unlocking.
-   Rooting or jailbreaking.
-   Automatic application removal.
-   Automatic cleanup of device artifacts.
-   Automatic quarantine or modification of original evidence.
-   Unauthorized device-side writes.
-   Unreviewed changes to device settings or security configuration.

These restrictions must be enforced below the GUI layer, in the Core
policy and acquisition broker. Hiding a control in the interface is
insufficient. No administrator role inside Guard may override these
restrictions.

Guard cannot control external tools or actions performed outside the
application. This limitation must be clearly documented.

### 5.1 Device-side side effects

Read-only acquisition is the default. Some supported acquisition methods
may create temporary device-side artifacts or require a user action,
such as enabling USB debugging.

A method that may write to the device may be considered only if all of
the following are true:

-   The operation is not destructive and is technically understood.
-   Its exact side effects are documented and reviewed.
-   The user receives a clear explanation before the operation.
-   Explicit, separate consent is obtained.
-   The operation is never silently or automatically initiated.
-   The audit record identifies the operation and its expected side
    effects.
-   No automatic cleanup is performed afterward.

If side effects are unknown, the operation must be blocked. Consent does
not authorize destructive operations prohibited by this specification.

## 6. High-risk journalist safety

When a user reports credible suspicion of targeted surveillance together
with a credible risk to personal safety, liberty or physical security,
Guard must present a prominent safety advisory regardless of scan
results.

The advisory must not be suppressed because:

-   No known indicator was found.
-   Antivirus results are negative.
-   Some or all checks passed.
-   The assessment is incomplete.
-   The host or Guard trust state is degraded.
-   The result is inconclusive.

The advisory must explain that advanced spyware may leave incomplete,
unavailable, deleted or unknown traces; that a compromised device may
manipulate diagnostic output; and that a scan cannot establish the
integrity of firmware, baseband or every part of the boot chain.

### 6.1 Safety guidance

Guard should recommend that a high-risk user plan next steps with a
qualified digital-security organization or professional through a
separate trusted communication channel. Guidance may include:

-   Planning a transition to a separately trusted device for sensitive
    communications.
-   Obtaining the replacement device through a trusted supply chain.
-   Setting it up from a clean state and applying official security
    updates.
-   Avoiding blind restoration of a complete backup from a suspected
    device.
-   Reviewing cloud accounts, authentication methods, SIM and eSIM
    security.
-   Preserving the original device when evidence preservation is
    necessary and safe.
-   Avoiding actions that could unnecessarily alert a suspected
    adversary.

The application must not pressure the user into an immediate device
change, restart, reset, cleanup or other action that could create danger
or destroy evidence. The advice must be contextual and must state that
the safest next step depends on the user's circumstances.

## 7. Human-factor safeguards

The interface must support non-technical users and forensic
practitioners.

Required safeguards:

-   Clear device identification before acquisition.
-   Plain-language descriptions of every consequential operation.
-   Clear distinction between device selection, evidence import and case
    export.
-   Confirmation for consequential actions.
-   Prevention of accidental duplicate sessions and double execution.
-   Safe cancellation and preservation of completed work.
-   Keyboard navigation, screen-reader support and readable text
    scaling.
-   No arbitrary shell command interface.
-   No automatic mounting, formatting or deletion of unrelated disks.
-   Explicit selection of evidence storage.
-   Warnings that do not rely on color alone.

------------------------------------------------------------------------

# PART III --- SUPPORTED ENVIRONMENTS

## 8. Production environment

The primary high-risk workflow must use a separately verified Linux
workstation or a verified Linux Live USB environment.

### 8.1 Installed Linux

Guard may support a maintained Linux distribution with:

-   A documented supported kernel and dependency set.
-   Verified application and tool packages.
-   Controlled, authenticated updates.
-   Explicit evidence-storage selection.
-   No automatic mounting of unrelated internal disks.
-   Encrypted case storage.

The supported distribution and release must be selected based on
maintenance, security, compatibility and reproducibility. Rolling
distributions should not be the default production baseline.

### 8.2 Linux Live USB

A bootable Linux Live environment is a production delivery target, but
it is not a prerequisite for proving the core detection pipeline.

The Live image should provide:

-   Guard and its GUI.
-   The selected, reviewed mobile-forensics adapters.
-   The selected offline detection rules and intelligence package.
-   Evidence management and reporting.
-   Documentation and integrity verification.

Requirements:

-   Signed release artifacts and verifiable checksums.
-   Read-only operating-system components where practical.
-   No automatic mounting or modification of internal disks.
-   Explicit evidence-storage selection.
-   Optional encrypted persistent case storage.
-   Offline operation for acquisition replay and analysis.
-   Documented limitations of the boot environment and hardware support.

USB capacity must be based on the actual reviewed offline package. Do
not promise that every optional database or tool fits on a fixed-size
device.

### 8.3 Windows and WSL2

Windows and WSL2 may be used for development, controlled tests and
non-high-risk case review when their limitations are clearly shown.

WSL2 is controlled by the Windows host and is not an independent trust
boundary. A compromised Windows host may compromise Guard inside WSL2.

A Windows host assessment may report selected posture observations, but
Guard must not claim comprehensive Windows attestation or independent
trust merely because those checks pass.

High-risk acquisition must not be described as independently trusted
when performed inside WSL2.

### 8.4 No mobile companion application

Do not create an application, persistent agent, background monitor or
surveillance logger that must be installed on the investigated phone.

------------------------------------------------------------------------

# PART IV --- DEVICE ACQUISITION

## 9. Android

Support non-rooted Android devices. Root access and bootloader unlocking
must not be required or recommended.

Potential acquisition inputs include:

-   ADB using a fixed, reviewed command allowlist.
-   AndroidQF, subject to a separate tool and side-effect review.
-   Supported Android backups.
-   User-provided diagnostic archives.
-   Available package, permission and security metadata.
-   Available system and crash logs.
-   Other documented forensic artifacts that can be obtained safely.

### 9.1 ADB policy

ADB is optional and requires informed consent.

Guard must explain:

-   What USB debugging does.
-   Which computer is being authorized.
-   What data the selected checks may access.
-   That read queries can still create operating-system logs or other
    forensic side effects.

Only documented, fixed read-only commands may be exposed through the
acquisition broker. There must be no arbitrary command entry. Commands
must be versioned, tested and reviewed for side effects.

### 9.2 AndroidQF

AndroidQF must be integrated only as a separately verified external
component.

Before enabling an adapter, record:

-   Official source and pinned release or commit.
-   License and dependency review.
-   Required permissions and user actions.
-   Device-side writes or temporary artifacts.
-   Supported device and OS combinations.
-   Failure and disconnection behavior.
-   Output format and evidence-integrity handling.

Do not describe AndroidQF as strictly read-only if its documented
workflow creates device-side artifacts.

### 9.3 Android checks

Where available and technically supported, inspect:

-   Android version and security patch level.
-   Verified Boot and bootloader indicators.
-   Device integrity indicators exposed by the OS.
-   Installed package inventory and installation source.
-   Package signatures and certificate metadata.
-   Permissions and special privileges.
-   Accessibility services.
-   Device administrators and management profiles.
-   VPN and relevant network configuration.
-   Certificate authorities where accessible.
-   Developer settings and USB debugging state.
-   Available persistence indicators.
-   Available system and crash logs.

Each check must state the source, acquisition method and access
limitation. An unavailable artifact must not be inferred from an empty
result.

## 10. iOS and iPadOS

Support non-jailbroken iPhone and iPad devices through documented,
supported inputs, including:

-   Local backups, including encrypted backups when the user can
    legitimately provide access through a supported method.
-   Sysdiagnose archives.
-   Available diagnostic logs.
-   User-provided exports.
-   Supported application and configuration metadata.
-   Other documented forensic artifacts.

Do not bypass iOS encryption, exploit device protections or claim full
filesystem access when it is unavailable.

If an encrypted backup cannot be analyzed through a supported method,
preserve the original input and report the relevant analysis as
`NOT_RUN` or `BLOCKED`, with an explanation. Do not silently treat it as
analyzed.

Document supported device models, OS versions, backup formats and known
acquisition limitations.

Provide guidance about Apple's Lockdown Mode and official Apple
threat-notification information. Such guidance is protective advice, not
evidence that a device is or is not compromised.

## 11. Acquisition coverage

For each device and acquisition method, record:

-   What was requested.
-   What was actually acquired.
-   What was not acquired.
-   Why an item was unavailable, unsupported, blocked or skipped.
-   Tool and adapter versions.
-   Relevant user actions and consent.
-   Start and end timestamps.
-   Errors and partial results.
-   Expected side effects.

Use these operation states consistently:

-   `COMPLETED`
-   `PARTIAL`
-   `FAILED`
-   `BLOCKED`
-   `NOT_SUPPORTED`
-   `NOT_AVAILABLE`
-   `NOT_RUN`
-   `INCONCLUSIVE`

A complete assessment means that all applicable mandatory checks in the
declared scope were completed. It does not mean that every partition,
process, memory region, firmware component or inaccessible
operating-system artifact was acquired.

------------------------------------------------------------------------

# PART V --- MOBILE FORENSIC ANALYSIS AND DETECTION

## 12. Detection pipeline

The core investigation pipeline must be explicit and reproducible:

1.  Identify the selected device or imported evidence source.
2.  Explain the acquisition method and obtain required consent.
3.  Acquire or import only supported artifacts.
4.  Preserve original inputs and calculate integrity hashes.
5.  Normalize metadata without changing original evidence.
6.  Run applicable, verified parsers and detection methods.
7.  Correlate findings with the relevant intelligence sources.
8.  Preserve tool output, diagnostics and missing-coverage records.
9.  Produce a report tied to the exact case inventory and tool/database
    versions.
10. Export the complete available case when requested.

Offline analysis of already acquired evidence may run concurrently when
safe. Operations against the same connected phone must be serialized
whenever concurrent access could conflict or change acquisition
behavior.

## 13. Detection methods

Guard should combine independent methods where they can inspect relevant
evidence. There is no fixed requirement to ship a certain number of
engines.

The initial core should prioritize methods with a direct, documented
relationship to Android/iOS artifacts and targeted-spyware research:

-   MVT analysis of supported Android and iOS artifacts.
-   AndroidQF acquisition and supported downstream analysis.
-   Verified public spyware IOC matching.
-   YARA or YARA-X rules against supported acquired files or artifacts.
-   Application package, signature and certificate analysis where the
    input is available.
-   Permission, accessibility, administrator, profile, VPN and
    configuration analysis where exposed.
-   Timeline and cross-artifact correlation where the necessary
    artifacts exist.
-   ClamAV as an optional generic file-scanning adapter for supported
    acquired files---not as proof that a phone is free of mobile
    spyware.

YARA and YARA-X are rule-matching engines, not traditional antivirus
products. IOC matching, static analysis, configuration checks,
reputation data and forensic parsers must be identified as different
method types.

A tool adapter being present does not prove that the tool is installed,
its database is available, a relevant artifact was acquired or an
analysis actually ran.

## 14. Spyware threat coverage

Research and detection work should prioritize publicly documented
indicators and forensic artifacts associated with:

-   Pegasus.
-   Predator.
-   Reign.
-   Graphite.
-   Other commercial spyware families.
-   Stalkerware and malicious mobile applications.
-   Other targeted-surveillance campaigns supported by credible public
    research.

Relevant sources may include MVT, Amnesty Security Lab, Citizen Lab,
public forensic reports, Apple and Google security publications, and
independently reviewed public IOC collections.

Family names in this section define research priorities, not a promise
of detection.

### 14.1 Detection limitations

Guard must never claim that it detects every infection or every version
of any spyware family.

A lack of known indicators does not exclude:

-   Unknown or changed exploit chains.
-   Fileless or temporary implants.
-   Deleted, rotated or unavailable logs.
-   Previously patched vulnerabilities.
-   Modified system components.
-   Firmware, baseband or boot-chain compromise.
-   Evidence manipulation by a compromised device.
-   New campaigns for which public indicators do not yet exist.

Guard must not attempt to trigger spyware, execute suspicious
applications to provoke behavior, or perform active exploitation to test
whether a device is infected. Use passive forensic evidence and
supported diagnostic artifacts.

## 15. Application and configuration analysis

Where relevant artifacts are available, evaluate:

-   Package or bundle identity.
-   Publisher and signing identity.
-   Certificate chain and signature metadata.
-   Version and available lineage information.
-   Installation source, where exposed.
-   Permissions and special privileges.
-   Accessibility, device-administrator and management-profile status.
-   VPN, network and certificate configuration.
-   Background services and persistence-related artifacts.
-   Known malicious patterns and relevant external intelligence.
-   Unexpected changes between available versions.

A valid signature does not prove benign behavior. An unknown application
is not automatically malicious. Every suspicious classification must
explain the evidence and alternative benign explanations where relevant.

## 16. Finding classification

Do not use one green/red status as the complete result.

Every finding must include, where available:

-   Finding type and severity.
-   The exact supporting artifact or IOC.
-   Source and provenance.
-   Tool, rule and database versions.
-   Acquisition and analysis timestamps.
-   Whether the match is exact, partial, heuristic or contextual.
-   Confidence rationale and known false-positive conditions.
-   Any corroborating or contradictory evidence.
-   Recommended safe next step.

Use explicit result language such as:

-   **Confirmed indicator match:** an exact, validated match to a
    documented indicator; this is not automatically proof of a complete
    infection chain.
-   **Corroborated suspicious activity:** multiple relevant artifacts
    support a suspicious interpretation.
-   **Uncorroborated anomaly:** an unusual artifact exists but is
    insufficient to attribute malicious activity.
-   **No known indicators found in the examined artifacts:** no match
    was found within the stated coverage; this is not a clean bill of
    health.
-   **Inconclusive:** evidence, access, database state or tool behavior
    prevents a reliable conclusion.

Do not issue a global "device is clean" conclusion.

------------------------------------------------------------------------

# PART VI --- THREAT INTELLIGENCE

## 17. Intelligence-source policy

Maintain a small, reviewed set of sources that directly support the
current detection scope.

Potential sources include:

-   MVT indicators.
-   Public spyware IOC collections from reviewed research organizations.
-   Amnesty Security Lab and Citizen Lab publications.
-   Apple and Android security bulletins.
-   Relevant, licensed YARA rule repositories.
-   Relevant vulnerability and exploitation advisories.
-   Other sources approved through documented review.

General-purpose sources such as MalwareBazaar, ThreatFox, URLhaus,
Emerging Threats, MITRE ATT&CK, CVE/NVD, CISA KEV, Exodus Privacy,
Tracker Radar, Zeek and Suricata may be useful for particular artifacts
or future extensions. They are not all mandatory, and their presence
must not be presented as direct coverage of commercial mobile spyware.

Every source must be evaluated for:

-   Publisher and provenance.
-   Relevance to supported artifacts and detection goals.
-   License and redistribution terms.
-   Update mechanism and freshness.
-   Integrity and signature availability.
-   Known false-positive and coverage limitations.
-   Data collection, telemetry and privacy implications.

Do not assume that a public feed is accurate, complete, current or
legally reusable.

## 18. Database health and updates

For each enabled source, record:

-   Source and publisher.
-   Version or revision.
-   Creation and update dates when supplied.
-   Last successful update.
-   Last integrity verification.
-   Signature status, where signatures exist.
-   Cryptographic hash.
-   License.
-   Freshness policy.
-   Compatibility.
-   Known limitations.
-   Last update failure.
-   Current health state.

Use individual freshness policies. Historical research may remain useful
for years; rapidly changing indicators may need frequent updates.

Suggested states:

-   `CURRENT`
-   `AGING`
-   `STALE`
-   `EXPIRED`
-   `UPDATE_FAILED`
-   `INTEGRITY_FAILED`
-   `SIGNATURE_INVALID`
-   `OFFLINE`
-   `UNKNOWN`

Before a full analysis, verify the integrity and compatibility of the
enabled sources and report their freshness. A critical source with
failed integrity or invalid required signature must not be used.

### 18.1 Update security

The core release must support authenticated updates for the Guard
application, enabled tools, rules and intelligence packages.

Minimum requirements:

-   Pinned and reviewed publishers/keys.
-   Signed metadata or an equivalent authenticated trust mechanism.
-   Cryptographic integrity verification.
-   Version and compatibility checks.
-   Rollback protection for security-sensitive metadata.
-   Atomic or recoverable installation where practical.
-   Update audit records.
-   A signed offline update-package workflow.

Adopting the full TUF specification may be evaluated as a later
hardening step. The alpha must not claim TUF compliance unless the
relevant implementation and tests exist.

No source, publisher or signing key may be silently trusted merely
because it is newly encountered.

Optional idle scheduling is not required for the core release. The user
must be able to inspect and control update behavior.

------------------------------------------------------------------------

# PART VII --- EVIDENCE, CASES AND REPORTING

## 19. Evidence preservation

Evidence handling is a core product responsibility, not optional
infrastructure.

Required capabilities:

-   Preserve original acquired files and imported archives.
-   Record SHA-256 hashes or an explicitly documented
    stronger/equivalent integrity mechanism.
-   Use encrypted case storage.
-   Use authenticated encryption such as the implemented AES-GCM design,
    with reviewed key handling.
-   Maintain a signed case inventory or manifest.
-   Maintain a tamper-evident audit trail for security-relevant case
    operations.
-   Separate cases and prevent one case from accessing another without
    authorization.
-   Preserve partial acquisition and analysis results.
-   Verify evidence and inventory integrity during case review and
    export.
-   Document key recovery and loss limitations.

Do not modify originals during parsing or analysis. Derived files must
be stored separately and linked to their source artifacts.

The application must not log passwords, backup passcodes, tokens,
private keys or unnecessary personal content.

## 20. Case export

Provide a complete encrypted export of the available case.

The export must include, where applicable:

-   Original acquired artifacts.
-   Evidence hashes and inventory.
-   Acquisition records and limitations.
-   Analysis outputs and tool diagnostics.
-   Failed, skipped and missing-check records.
-   Tool, module, rule and database versions.
-   Database freshness and provenance.
-   Relevant audit events and timestamps.
-   Findings and report.
-   Chain-of-custody information.
-   Export manifest and signature.

A complete case export means all available materials recorded in that
case. It does not mean the device was fully extracted.

Before export, show the destination and the categories of data included.
Require explicit user action. Protect the exported package with
encryption and integrity verification. Do not upload or transmit case
material automatically.

A separate minimized or redacted sharing package may be offered later,
but it must never replace or silently alter the original complete case.

## 21. Reporting

Every report must show:

-   Device and OS information available to Guard.
-   Acquisition source and method.
-   Acquisition scope and limitations.
-   Checks completed, partial, failed, blocked, unavailable and not run.
-   Findings and their supporting artifacts.
-   Tools, versions, rules and intelligence sources.
-   Database health and freshness.
-   Guard integrity and host trust observations within their scope.
-   Evidence hashes and case-inventory identity.
-   Relevant timestamps.
-   Known limitations and alternative explanations.
-   Safety recommendations where applicable.

Reports must be generated from the case record and pinned to the
selected case inventory. A report must not silently change when an
intelligence source is later updated.

One primary report format with selectable language is sufficient for the
core release. Multiple near-identical HTML variants are not a product
requirement.

------------------------------------------------------------------------

# PART VIII --- HOST TRUST AND GUARD SELF-INTEGRITY

## 22. Limited host trust assessment

The host computer is part of the forensic trust boundary. However, Guard
is not required to become a full host EDR or endpoint security suite.

The core host assessment should be limited to observations that
materially affect the trustworthiness of the current investigation, such
as:

-   Operating system and kernel identity/version.
-   Whether the environment is WSL2, a supported Linux installation or a
    verified Live environment.
-   Relevant Secure Boot or boot-integrity observations where available.
-   Guard executable and critical component integrity.
-   Integrity of enabled tools, rules and databases.
-   Evidence-storage status and access.
-   Relevant security warnings or known limitations of the environment.

Host checks must be read-only and must not automatically change OS
security settings.

A passing check means only that the specified observation passed. It
does not prove the host is uncompromised.

Comprehensive inventory of every Windows driver, scheduled task,
account, service, process, remote session and security product is
outside the core product scope. Such information may be collected by a
separate specialist tool, not recreated inside Guard.

## 23. Guard self-integrity and runtime response

Guard must verify the integrity and provenance of its own critical
executable components, enabled adapters, configuration, rules, databases
and trusted update metadata.

Where a reliable integrity signal is available during a session, Guard
may monitor critical components for unexpected changes.

If Guard detects a critical integrity failure or tampering signal:

1.  Record the event and affected component.
2.  Preserve completed evidence and partial results.
3.  Stop issuing new device-acquisition commands when continuing could
    compromise trust or evidence.
4.  Mark affected results and the session trust state appropriately.
5.  Notify the user.
6.  Require a new trust assessment before a new trusted acquisition
    session.

Do not automatically delete, repair, replace or quarantine suspicious
files.

Do not claim that in-process monitoring can defeat a compromised kernel,
hypervisor or host. Do not claim comprehensive host attestation unless
an independent trust mechanism and its limits have been demonstrated.

## 24. Isolation and permissions

Third-party tools and parsers that process untrusted evidence must not
execute inside the Go Core process.

Use process isolation and platform-appropriate restrictions for
high-risk parsers and external tools. On Linux, use available
namespaces, seccomp, rlimits and other suitable controls where supported
and tested.

If isolation setup fails, do not silently fall back to an unrestricted
execution path. Mark the operation blocked or run only under an
explicitly documented lower-trust mode that is not represented as
equivalent.

Windows isolation limitations must be explicit. Do not claim that a
Windows process is sandboxed merely because it is a separate process.

Each adapter must have:

-   A documented purpose and supported inputs.
-   A versioned input/output contract.
-   Explicit permissions.
-   Resource and time limits.
-   Bounded output.
-   Failure and cancellation behavior.
-   Tests and documentation.
-   A provenance and license record.

------------------------------------------------------------------------

# PART IX --- APPLICATION ARCHITECTURE

## 25. Technology stack

The current Go, Python, Wails, React and TypeScript stack may be
retained if it remains maintainable and passes the project's security
and compatibility requirements.

Suggested responsibility boundaries:

**Go Core** - Investigation lifecycle and orchestration. - Security
policy and acquisition broker. - Device/session management. - Adapter
lifecycle and bounded IPC. - Evidence and case coordination. - Audit
events. - Update and integrity verification.

**Python adapters** - Integration with selected forensic tools. -
Supported parsers and analysis pipelines. - IOC matching and timeline
generation where justified. - Structured outputs and diagnostics.

**Wails / React / TypeScript** - User interface, consent, progress,
findings, case review and reports.

Do not rewrite mature third-party forensic engines merely to make them
native to Guard.

## 26. Modular design without module-count targets

Use a small, explicit registry of supported adapters. Add an adapter
only when it serves a defined forensic purpose and has an owner,
supported inputs, tests and a maintenance plan.

There is no requirement to support 100 modules. Module count is not a
quality metric.

Core responsibilities should remain cohesive rather than being split
into dozens of nominal modules. A separate process is required where it
creates a real security or failure-isolation boundary, not merely to
increase modularity.

A third-party adapter must not be able to:

-   Change Core security policy.
-   Access unrelated cases.
-   Modify original evidence.
-   Modify another adapter.
-   Bypass resource limits.
-   Install or update dependencies outside the authenticated update
    process.
-   Execute arbitrary commands supplied by evidence or by the UI.

One adapter failure must not crash unrelated analysis or destroy the
case. Preserve completed outputs and record the failure.

## 27. Resource management

The core needs bounded resource use, not a complex optimization
platform.

Required:

-   Per-operation time limits.
-   Memory and output limits where practical.
-   Input-size and archive-expansion limits.
-   Disk-space checks and reservations for case operations.
-   Serialization of conflicting device operations.
-   Bounded concurrency for independent offline tasks.
-   Cancellation and backpressure.
-   Preservation of completed results when work stops.

A simple safe scheduler is sufficient. User-facing
SAFE/BALANCED/PERFORMANCE modes and sophisticated adaptive scheduling
are optional and must not delay validated mobile detection.

------------------------------------------------------------------------

# PART X --- USER INTERFACE AND LOCALIZATION

## 28. Core interface

The primary workflow should be organized around:

1.  Start or open an investigation.
2.  Identify a device or import supported evidence.
3.  Explain acquisition and obtain consent.
4.  Show acquisition progress and coverage.
5.  Run applicable analysis.
6.  Review findings and supporting evidence.
7.  Review limitations and safety guidance.
8.  Verify and export the case.

The user must be able to see whether a tool is installed, available,
configured, current and actually executed. These states must not be
conflated.

The interface must explain technical findings in plain language while
preserving precise forensic details for specialists.

Host diagnostics, module registries, AI tools and advanced logs must not
dominate the main journalist workflow.

## 29. Localization and themes

Retain the planned languages:

-   English.
-   Simplified Chinese.
-   Russian.
-   Persian, including right-to-left layout.

Localization should be completed in release stages, but every
safety-critical warning and consequential action must be correctly
translated before that language is presented as fully supported.

English remains the source language for code and repository
documentation. Russian is permitted in Russian UI translation resources.

White, black and gray themes may be retained. Theme work must not take
priority over acquisition correctness, evidence integrity, detection
validation or accessibility.

------------------------------------------------------------------------

# PART XI --- AI: OPTIONAL ASSISTANCE, NOT DETECTION AUTHORITY

## 30. AI scope

AI is optional and is not part of the core detection verdict.

The core product must work offline without an AI model. AI must not be
required to run IOC matching, forensic parsers, signature checks or
mandatory detection methods.

A later AI-assisted review may help explain already-derived findings,
summarize timelines or suggest correlations. It must:

-   Cite exact case artifacts and source locations.
-   Distinguish observations from interpretations.
-   State the coverage of the data it actually processed.
-   Report unprocessed or unsupported artifacts.
-   Present alternative explanations where appropriate.
-   Never create a detection solely from generated text.
-   Never make a definitive malware determination without supporting
    forensic evidence.

AI output must be labeled as an analyst aid or draft and must be
reviewed by a human.

## 31. AI safety and privacy

Treat every evidence artifact, recovered message, filename, document and
IOC description as untrusted data.

AI must never:

-   Execute instructions found in evidence.
-   Run commands on the phone or host.
-   Modify original evidence.
-   Change detection rules or security policy.
-   Upload case data to an external provider without separate, explicit
    consent.

Local AI may be evaluated as a later optional feature. External
providers are opt-in only and must disclose what data leaves the device,
the provider, processing terms and practical privacy limitations.

Preparing a complete AI dataset, exporting all case material for
external AI, or claiming that an entire case was analyzed by AI is not a
core release requirement.

------------------------------------------------------------------------

# PART XII --- TOOL AND SOURCE REVIEW

## 32. Tool-selection policy

The project must prefer maintained, independently reviewable tools with
clear provenance and compatible licenses.

Every candidate must be reviewed for:

-   Direct relevance to mobile-device artifacts.
-   Supported operating systems and inputs.
-   Maintenance status and pinned version.
-   License and redistribution constraints.
-   Dependencies and known vulnerabilities.
-   Network behavior and telemetry.
-   Evidence handling and side effects.
-   Isolation requirements.
-   Testability and output quality.

Candidate tools are not approved integrations merely because they appear
in this specification.

### 32.1 Core candidates

The initial review priority should be:

-   Mobile Verification Toolkit (MVT).
-   AndroidQF.
-   YARA or YARA-X.
-   ClamAV for limited generic file scanning of supported acquired
    files.
-   Selected Android/iOS artifact parsers that demonstrably improve
    coverage.

### 32.2 Optional specialist tools

The following are not mandatory components of the default build.
Evaluate them only when the required evidence type exists and there is a
defined use case:

-   ALEAPP and iLEAPP.
-   libimobiledevice components.
-   The Sleuth Kit and Autopsy.
-   Plaso and Timesketch.
-   Volatility 3.
-   Zeek and Suricata.
-   capa and other static-analysis tools.

For example, network-analysis tools are useful only when relevant
network captures or telemetry are available. Memory-analysis tools must
not be included merely because they are prominent forensic products.

Commercial tools such as Cellebrite UFED, GrayKey, Magnet AXIOM, Oxygen
Forensics and MSAB XRY may be studied through public documentation as
research references. They are not approved integrations. Do not bypass
licensing, redistribute proprietary binaries or reverse engineer
protected products without authorization.

------------------------------------------------------------------------

# PART XIII --- LOGGING, UPDATES AND SUPPLY CHAIN

## 33. Audit and operational logs

Maintain a separate case audit namespace.

Mandatory security and evidence events cannot be disabled. Operational
verbosity may be configurable.

Record, as appropriate:

-   Session and adapter lifecycle.
-   Consent and acquisition method.
-   Tool execution and version.
-   Start/end time and result state.
-   Errors, warnings and cancellation.
-   Evidence import, hashing, storage and export.
-   Database and rule updates.
-   Integrity failures.
-   User-approved consequential actions.

Do not log passwords, backup passcodes, private keys, tokens or
unnecessary contents of personal messages and documents.

Provide bounded log retention, rotation, integrity protection and
encrypted storage where appropriate. The audit log must not become an
unnecessary second copy of sensitive evidence.

## 34. Dependency and supply-chain security

For every shipped dependency or external tool, record:

-   Name and version.
-   Publisher and official source.
-   License.
-   Maintenance status.
-   Direct and transitive dependencies where available.
-   Known vulnerabilities.
-   Update policy.
-   Telemetry and data handling.
-   Reason for inclusion.

For releases, provide as applicable:

-   SBOM in SPDX or CycloneDX.
-   Dependency and license reports.
-   Secret scanning.
-   Vulnerability scanning.
-   Signed release artifacts.
-   SHA-256 checksums.
-   Build provenance.
-   Reproducibility information where practical.

Do not claim an independent audit, certification or reproducible build
unless it was actually performed and evidence is available.

## 35. Release and repository safety

Only publish source files and release artifacts authorized by the project owner.

Do not place credentials, private signing keys, operational case data or
real journalist evidence in the repository.

Use a secure credential manager or supported secret mechanism. Do not
hard-code a credential-file path or expose credential contents in
documentation, logs or build output.

Initial live testing must use synthetic forensic fixtures and dedicated
non-sensitive test devices. Do not use an operational journalist's phone
for unvalidated software.

Every alpha release must be clearly labeled `ALPHA / NOT FOR PRODUCTION`
and include known limitations, test results, SBOM, provenance where
available, signatures and checksums.

------------------------------------------------------------------------

# PART XIV --- TESTING AND DETECTION VALIDATION

## 36. Testing principles

Every shipped adapter, parser and security-sensitive component must have
tests appropriate to its risk and supported inputs.

A test that was skipped, blocked or not run must never be reported as
passed.

The project must distinguish:

-   `PASSED`
-   `FAILED`
-   `SKIPPED`
-   `BLOCKED`
-   `NOT_TESTED`
-   `NOT_APPLICABLE`

## 37. Required test categories

### 37.1 Unit and integration tests

Test normal, invalid, empty, missing, malformed and boundary inputs;
permissions; cancellation; timeouts; resource limits; IPC; evidence
access; and error handling.

### 37.2 Parser and archive security

Fuzz high-risk parsers and untrusted input boundaries, including
supported ZIP, TAR, JSON, XML, SQLite, plist, binary, log,
application-package and ADB-response formats.

Test path traversal, symlink abuse, archive expansion limits, integer
overflows, excessive recursion, malformed metadata, CPU exhaustion and
memory exhaustion.

### 37.3 Evidence and security invariants

Verify that:

-   Original evidence is not modified by analysis.
-   Invalid signatures are rejected.
-   Failed integrity checks do not produce a trusted state.
-   Missing or stale databases are not reported as current.
-   Incomplete scans are not reported as complete.
-   Unknown adapters are not silently trusted.
-   Exported artifacts match their recorded hashes.
-   Cancellation preserves completed evidence.
-   A failed adapter cannot silently report success.

### 37.4 Detection validation

This is a top-level release gate, not an optional polish task.

For every detection method and rule set, maintain a validation record
that identifies:

-   The exact tool, version, rules and intelligence data.
-   The artifact types and device/OS versions tested.
-   Positive test fixtures and what each fixture represents.
-   Negative and benign fixtures used to evaluate false positives.
-   Expected result and observed result.
-   Known gaps and unsupported cases.
-   Reproduction instructions and test evidence.

Use synthetic fixtures, legally obtained test data and dedicated lab
devices. Do not create or deploy live spyware, exploit phones or use
operational devices to generate test infections.

Do not publish a detection-rate claim unless the test dataset, labeling
method, coverage and limitations are documented and the result is
reproducible.

The absence of a test fixture for a sophisticated spyware family must be
stated plainly; it must not be converted into a claim of detection
capability.

### 37.5 Real-device compatibility

Maintain a tested compatibility matrix for supported Android and iOS
device/OS combinations.

Test acquisition success, partial acquisition, device disconnection,
user cancellation, backup formats, encrypted-input handling, missing
artifacts, tool errors and evidence integrity.

Emulator tests and synthetic files are useful but do not replace
physical-device validation.

### 37.6 Fault and recovery tests

Test interrupted acquisition, process crashes, USB disconnection,
disk-full conditions, memory pressure, corrupt databases, invalid
signatures, interrupted updates, logging failures and interrupted
exports.

Verify that original evidence remains intact and partial results are
accurately represented.

### 37.7 Security and human-factor tests

Test security policy enforcement, permissions, IPC boundaries, module
isolation, update verification, wrong-device selection, double clicks,
accidental cancellation, keyboard navigation, screen readers, text
scaling and localization.

## 38. Quality gates

-   All mandatory security tests for a release must pass.
-   No unresolved critical security defect may ship without documented
    exceptional risk acceptance.
-   Destructive-operation policy paths require explicit branch coverage
    and negative tests; aim for complete branch coverage of this small
    policy surface where technically achievable.
-   Core security-critical packages should target at least 90% branch
    coverage where meaningful, with exclusions documented.
-   High-risk parsers require fuzz testing.
-   Critical policy and integrity logic should receive mutation testing
    where practical.
-   Coverage percentages are not proof of security or detection
    effectiveness.
-   Detection claims require detection-validation evidence, not merely
    unit-test coverage.

------------------------------------------------------------------------

# PART XV --- DOCUMENTATION AND PROJECT KNOWLEDGE

## 39. Project documentation

Maintain concise, current documentation sufficient for a new developer
or AI agent to understand:

-   Mission and scope.
-   Architecture and trust boundaries.
-   Safety invariants.
-   Device compatibility.
-   Acquisition methods and side effects.
-   Tool and source registry.
-   Intelligence-source policy.
-   Evidence handling.
-   AI policy.
-   Known limitations.
-   Test strategy and validation evidence.
-   Release and update policy.
-   Roadmap and architectural decisions.

`README.md` should direct contributors to the
authoritative documents.

`knowledge/REQUIREMENTS.md` must be the source
of truth for implementation status and requirement traceability. Do not
duplicate changing implementation status in this master specification.

AI-agent skills may be maintained for recurring, high-value workflows
such as safe acquisition, forensic validation, tool review, evidence
integrity and secure release. A large fixed catalog of separate skills
is not required.

## 40. Code quality

Use idiomatic Go, Python and TypeScript, explicit error handling, clear
boundaries and limited abstractions.

Document public APIs, security-sensitive behavior, non-obvious
constraints and side effects. Do not require a comment on every trivial
function; comments must explain purpose, behavior, invariants or risks
rather than repeat the code.

Keep all source code and repository documentation in English, except
approved UI translation resources.

------------------------------------------------------------------------

# PART XVI --- STANDARDS AND RESEARCH

## 41. Standards

Maintain a small registry of public standards and guidance that directly
informs the product. Candidate references include:

-   NIST SP 800-101 Rev. 1.
-   NIST SP 800-86.
-   NIST SP 800-218.
-   ISO/IEC 27037, 27041, 27042 and 27043.
-   The Update Framework.
-   SLSA.
-   Relevant Android security documentation.
-   Apple Platform Security documentation.
-   Relevant CIS guidance.

For each standard retained, record the official source, version,
applicable sections, project requirements, verification method and known
deviations.

Listing a standard does not establish certification, compliance or
independent assessment. FIPS or GOST requirements apply only where a
defined deployment jurisdiction or customer requirement makes them
relevant.

## 42. Threat research

Maintain a defensive research backlog focused on publicly documented
mobile surveillance techniques and the artifacts they may leave.

Research areas include exploit chains, zero-click and one-click attacks,
persistence, configuration/profile abuse, cloud-account compromise,
SIM/eSIM risks, network and DNS manipulation, firmware/baseband
limitations, supply-chain risks, physical access and anti-forensics.

Research must use public, legally available information. Do not claim
access to classified government methods or internal government
standards. Research findings must be translated into a detection
requirement only when a concrete observable artifact, supported data
source and validation method can be identified.

Broad research into law-enforcement products is optional and must not
delay mobile acquisition and detection validation.

------------------------------------------------------------------------

# PART XVII --- IMPLEMENTATION ROADMAP

## 43. Priority order

The roadmap is intentionally reordered so that the project proves its
core mobile-forensics value before expanding infrastructure.

### Stage 0 --- Scope and safety baseline

-   Confirm product scope and threat model.
-   Define Zero Destructive Operations and consent boundaries.
-   Define case and evidence schemas.
-   Define result states and report language.
-   Create requirement-to-test traceability.
-   Record current implementation status and known limitations.

### Stage 1 --- Reliable case and evidence foundation

-   Case lifecycle.
-   Original-artifact preservation.
-   Hashes and signed inventory.
-   Encrypted case storage.
-   Tamper-evident audit.
-   Safe import and complete case export.
-   Partial-result preservation.

### Stage 2 --- Android acquisition and assessment

-   Device identification.
-   Fixed ADB read allowlist.
-   Consent and side-effect explanations.
-   AndroidQF adapter review and validation.
-   Supported metadata and artifact acquisition.
-   Device/OS compatibility matrix.

### Stage 3 --- Core mobile detection

-   MVT integration for supported inputs.
-   Verified IOC matching.
-   YARA/YARA-X adapter for supported artifacts.
-   ClamAV only for its documented generic file-scanning use.
-   Application and configuration analysis.
-   Finding provenance and false-positive handling.
-   Reproducible positive/negative test fixtures.

### Stage 4 --- iOS acquisition and assessment

-   Backup import and preservation.
-   Supported MVT iOS analysis.
-   Sysdiagnose and diagnostic archive handling.
-   Explicit handling of encrypted or unsupported inputs.
-   Physical-device compatibility testing.

### Stage 5 --- Detection validation and reporting

-   Real-device test matrix.
-   Detection validation records.
-   Coverage and missing-check reporting.
-   Case-pinned reports.
-   Full encrypted export.
-   Independent review of detection claims.

### Stage 6 --- Production trust and packaging

-   Minimal host-readiness checks.
-   Guard self-integrity.
-   Signed application/tool/rule updates.
-   Linux production packaging.
-   Verified Live USB image.
-   SBOM, provenance, signatures and release tests.

### Stage 7 --- Usability and optional extensions

-   Complete safety-critical localization.
-   Accessibility and human-factor validation.
-   Optional specialist forensic adapters where justified.
-   Optional local AI review, clearly separated from detection.
-   Optional external AI only after privacy and consent review.

Each stage must pass its own acceptance criteria before dependent stages
are marked complete. A later stage must not be used to disguise an
incomplete earlier stage.

------------------------------------------------------------------------

# PART XVIII --- DEFINITION OF DONE

## 44. Adapter completion

An adapter is complete only when:

-   Its forensic purpose and supported inputs are documented.
-   Its source, version, license and dependencies are reviewed.
-   Its permissions and side effects are documented.
-   Its input and output schemas are validated.
-   Its resource limits and timeouts are defined.
-   Its isolation boundary is tested.
-   Its success, partial, failure and cancellation behavior is tested.
-   Its outputs preserve provenance and link to source evidence.
-   Its known limitations are documented.
-   Its tests and validation records are available.

## 45. Detection-method completion

A detection method is complete only when:

-   It identifies the exact artifact types it can inspect.
-   Its rules, indicators or analytical logic have provenance.
-   Positive and negative test fixtures exist where legally and
    technically possible.
-   False-positive conditions are documented.
-   Its output is reproducible.
-   Its coverage and unsupported cases are explicit.
-   It does not claim coverage beyond the tested inputs.

## 46. Controlled alpha readiness

A controlled alpha may be distributed only when:

-   Zero Destructive Operations is enforced below the GUI.
-   Consent and acquisition side effects are clear.
-   Original evidence is preserved and integrity-checked.
-   Case encryption and export are tested.
-   Required adapters are isolated to their documented level.
-   Missing checks and partial results are reported correctly.
-   Enabled intelligence sources are authenticated and their freshness
    is shown.
-   Detection methods have documented validation evidence.
-   Critical security tests pass.
-   Known limitations are published.
-   The build is signed and checksummed.
-   SBOM and available build provenance are included.
-   Publication of the repository and artifacts is explicitly authorized.
-   The product is labeled `ALPHA / NOT FOR PRODUCTION`.

## 47. Mandatory report limitations

Every report must state, where relevant:

-   No single tool detects every spyware family.
-   Public indicators are incomplete and may become stale.
-   A negative scan does not prove that the device is safe.
-   Rootless Android and non-jailbroken iOS acquisition are limited by
    OS permissions and security controls.
-   Full filesystem access is not guaranteed.
-   Encrypted or unsupported inputs may be preserved but not analyzed.
-   Firmware, baseband and boot-chain integrity may not be fully
    verifiable.
-   A compromised phone may manipulate its own diagnostic output.
-   A compromised host may manipulate Guard or its results.
-   WSL2 is not an independent trust boundary.
-   In-process monitoring cannot independently prove a compromised
    kernel or hypervisor trustworthy.
-   AI-assisted interpretation, if enabled, is not a detection engine
    and may be incomplete.
-   No finite test suite proves the absence of all vulnerabilities or
    spyware.

These limitations must be visible in the UI and in the exported report,
not hidden only in documentation.

------------------------------------------------------------------------

# PART XIX --- DISPOSITION OF THE ORIGINAL SPECIFICATION

The following table explains how the original PressGuard specification
is narrowed. "Defer" means retain as a possible future extension, not
promise it in the core product.

  -----------------------------------------------------------------------
  Original area                       Revised decision
  ----------------------------------- -----------------------------------
  Mission and fundamental safety      **Keep.** Narrow the mission to
  principles                          mobile forensics and
                                      targeted-surveillance assessment.

  Zero Destructive Operations         **Keep and clarify.** Enforce below
                                      the GUI; document the limited
                                      consented side-effect exception
                                      without allowing destructive
                                      actions.

  High-risk journalist safety         **Keep.** Make guidance contextual
                                      and avoid pressuring users into
                                      actions that may alert an adversary
                                      or destroy evidence.

  Human-factor security               **Keep.** Prioritize device
                                      selection, consent, cancellation,
                                      storage selection and
                                      accessibility.

  Linux installed and Live modes      **Keep.** Live USB is a production
                                      target, but detection validation
                                      comes first.

  Windows and WSL2 host security      **Narrow.** Keep trust warnings and
                                      limited posture checks; do not
                                      build a full Windows/WSL EDR.

  Android and iOS acquisition         **Keep and prioritize.** Validate
                                      on physical devices and document
                                      every acquisition limitation.

  Full acquisition and coverage       **Keep.** "Full" means all
  policy                              applicable supported checks, not
                                      complete filesystem extraction.

  MVT, AndroidQF, YARA and selected   **Keep as reviewed
  parsers                             candidates/adapters.** Presence of
                                      an adapter is not proof that the
                                      tool or data is ready.

  Broad disk, memory and network      **Defer.** Add only for a concrete
  forensics                           evidence source and validated use
                                      case.

  Fixed target of three to five       **Remove.** Use independent methods
  engines                             where relevant; do not optimize for
                                      engine count.

  ClamAV                              **Narrow.** Generic scanning of
                                      supported acquired files; not a
                                      primary Pegasus detector.

  Threat-intelligence manager and     **Keep, but curate sources.** Do
  health checks                       not require every candidate feed or
                                      automatic idle scheduling.

  Comprehensive host integrity        **Defer or remove from core.**
  inventory                           Retain only trust observations that
                                      materially affect the current case.

  Continuous host telemetry and       **Defer.** Retain critical Guard
  extensive adversarial monitoring    self-integrity checks and a safe
                                      response to tampering.

  100-module architecture             **Remove.** Use a small fixed
                                      adapter registry; no module-count
                                      target.

  Large catalog of 45 mandatory Core  **Replace.** Keep cohesive Core
  modules                             responsibilities; split only where
                                      a real security or failure boundary
                                      exists.

  Complex adaptive scheduler and      **Simplify.** Bounded concurrency,
  three performance modes             resource limits, device-operation
                                      serialization and safe cancellation
                                      are sufficient.

  Guard self-protection and signed    **Keep the essentials.** Verify
  updates                             critical components, rules,
                                      databases and update provenance;
                                      full TUF adoption may be later.

  Logging and audit                   **Keep.** Minimize sensitive
                                      content and avoid duplicating
                                      evidence unnecessarily.

  Multiple near-identical report      **Simplify.** One complete
  variants                            case-pinned report with language
                                      selection.

  AI analysis and complete AI dataset **Make optional/defer.** AI never
  export                              supplies detections and never
                                      receives evidence without explicit
                                      consent.

  Large catalog of commercial tools   **Move to research backlog.**
  and government research             Public research only; no implied
                                      integration or classified access.

  Large standards registry            **Curate.** Retain applicable
                                      guidance; never imply
                                      certification.

  Comment on every function           **Remove.** Document public APIs,
                                      security-sensitive behavior and
                                      non-obvious constraints.

  Very large mandatory AI-skill       **Simplify.** Maintain only skills
  catalog                             that support recurring, validated
                                      workflows.

  Unit, integration, fuzz, fault and  **Keep, risk-based.** Add explicit
  human-factor testing                detection validation and
                                      physical-device compatibility as
                                      release gates.

  Blanket coverage targets            **Refine.** Focus branch coverage
                                      on critical policy paths and
                                      meaningful Core logic; coverage is
                                      not proof of security.

  Reviewed sources, SBOM,             **Keep.** These protect the
  signatures and release provenance   integrity of the distributed tool.
  -----------------------------------------------------------------------

------------------------------------------------------------------------

# PART XX --- FINAL PROJECT PRINCIPLE

Guard must be a focused, trustworthy and independently verifiable tool
for assessing Android and iOS devices for signs of targeted
surveillance.

It must not become a universal protected operating system or a general
host-security platform.

Development priority is:

1.  Verified mobile acquisition.
2.  Verified spyware indicators and forensic analysis.
3.  Testing on real Android and iOS devices.
4.  Reproducible detection validation and false-positive evaluation.
5.  Evidence integrity and safe case handling.
6.  Clear reports that disclose every important limitation.
7.  Minimal, honest host-trust and application-integrity controls.
8.  Optional AI and specialist extensions only after the core is proven.

Do not add a feature merely because it is technically impressive or
appears in a candidate-tool list.

For every proposed feature, ask:

-   Does it improve mobile acquisition, detection, evidence integrity or
    user safety?
-   Can its output be validated?
-   Does it introduce new privacy, trust or maintenance risks?
-   Is there a concrete supported input for it?
-   Can it be deferred without weakening the core mission?

Prefer a small number of proven detection methods over a large number of
unvalidated features.

**The central measure of Guard is not how many tools it contains. It is
how accurately, safely and honestly it examines the evidence that is
actually available.**

**END OF GUARD MASTER TECHNICAL SPECIFICATION**
