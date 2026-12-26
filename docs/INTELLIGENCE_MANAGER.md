# Reviewed IOC sources and data updates

The desktop **Intelligence databases** page manages independent signed STIX IOC sources. Source data, signing keys and licenses are individually reviewed. Existing operator-only IOC configuration appears in this manager after explicit descriptor enrollment. The historical snapshot review records two public datasets eligible for offline evaluation under their published license. Activation requires the same independent approval as any other source.

## Owner workflow

1. Obtain a public source descriptor and independently establish its publisher key fingerprint. Choose its JSON file with the native dialog. The webview cannot supply filesystem paths or executable arguments.
2. Review publisher, component identifier, SHA-256 fingerprint of the decoded Ed25519 key, permitted licenses, individual freshness windows and optional download URLs. Enter the independently verified fingerprint and explicitly approve the policy.
3. Install an existing signed offline package, or check the approved HTTPS endpoints. Offline dialogs select exact metadata bytes, IOC package bytes, and a base64 Ed25519 signature. The format is described in [OFFLINE_UPDATES.md](OFFLINE_UPDATES.md) and [ISOLATION_AND_IOC.md](ISOLATION_AND_IOC.md).
4. Select the source for new investigations. Current sessions retain their source. At present one managed IOC source is active per case; enrollment of several sources does not mean all contribute to one investigation.

A descriptor uses the following fields (replace every placeholder with independently reviewed values; this is not a working trusted source):

```json
{
  "schema": 1,
  "kind": "stix2-ioc",
  "component": "reviewed-publisher-iocs",
  "publisher": "Independently verified publisher name",
  "public_key": "BASE64_OF_32_BYTE_ED25519_PUBLIC_KEY",
  "licenses": ["INDEPENDENTLY_APPROVED_LICENSE"],
  "aging_hours": 24,
  "stale_hours": 72,
  "expiry_hours": 168,
  "remote": {
    "metadata": "https://publisher.example/source/metadata.json",
    "signature": "https://publisher.example/source/metadata.sig",
    "payload": "https://publisher.example/source/package.json"
  }
}
```

The `remote` field is optional for offline-only sources. A descriptor cannot choose storage directories, scripts, command arguments or access tokens. Unsupported fields and trailing data are rejected. Signed metadata is authenticated over its exact bytes; duplicate top-level metadata fields, including escaped aliases, are rejected. Every candidate must pass publisher identity, approved license, payload and bundle hashes, STIX bundle inventory, and locally configured freshness checks before persistent sequence advancement. A payload cannot declare itself trusted or override local freshness thresholds.

Review tickets expire after five minutes and are single-use. A file changed after preview is not reread at confirmation. Re-enrollment with the same source/key preserves its original store and rollback history. Descriptor changes cannot replace publisher keys. Explicit dual-signed transitions through the original root use the separate key rotation workflow. The first-party IOC script must match its identity embedded in the compiled Core; downloaded scripts are never executed.

## Download boundary

The downloader sends only bounded GET requests for three approved public endpoints. No case/device identifiers, evidence, cookies, request bodies, credentials, environment proxy configuration or custom headers are accepted. HTTPS certificate validation is mandatory. Redirects remain on the original origin and are bounded. DNS is resolved once per connection and only validated public literal addresses are dialed; private, loopback, link-local and reserved destinations are rejected. Publisher-controlled data is never treated as instructions.

Signature, sequence, expiry and license are checked before payload download. An identical current signed header avoids downloading the unchanged payload. Deadlines and declared/streaming size limits bound responses. Transfer, hash, signature, license and rollback failures leave the previous verified data selected. Older signed versions never serve as recovery fallback for expired active data.

The manager retains an independent copy of the verified metadata and
signature before requesting the payload. Activation uses those exact bytes
to verify the returned payload and the approved license.

The source page offers a manual HTTPS check for each enrollment with approved
endpoints. The portable release task enables `--refresh-active-ioc`. It checks
only the selected managed source, using its approved endpoints when configured
or the [local inbox](#offline-maintenance-inbox) for an offline enrollment.
Both paths enforce the enrolled key, license, sequence and freshness policy.
An integrity stop blocks automatic activation. The [launcher schedule](INSTALL_GUARD.md#when-updates-run)
determines when the task runs. Source descriptors cannot change that schedule.

## Persistence, health and recovery

For a locally reviewed combined catalog, `tools/prepare_reviewed_ioc.py`
builds a signed offline package from numbered, digest-pinned STIX bundles.
The signing key belongs to the local reviewer. The package retains each
collection's upstream revision, digest, license and latest indicator date.
The source page displays those dates independently of the local review
date. Overall health uses the oldest collection date. New indicators
are available without refreshing the date of historical campaigns.

The desktop source details display version and sequence, publisher fingerprint,
approved freshness windows and licenses, verified package hash and license,
source update date, signed expiry and the current integrity probe's verification
time and signature status. The STIX object count is available only after the
bundle envelope passes validation. Zero is shown for a verified empty bundle.
Supported indicators and usable evidence are assessed when analysis runs.
Missing or unverified values remain unknown. Local update history displays the
last successful installation, download and failed attempt independently. A
network error can coexist with current verified data.

Concurrent history writes compare the exact record bytes they read and retry
a changed record. The summary keeps the later attempt, and the installation,
download and failure timestamps each retain the latest observed event of
that type.

Protected private source directories live outside case and owner-key storage. Cross-process shared usage locks pin sources during analysis; activation requires an exclusive lock. Compliant desktop and CLI updaters cannot replace an active source. OS locks release on process death. Blobs are synchronized in staging before immutable publication; interrupted writes cannot occupy final blob names. Accepted receipts, previous blobs and inactive staging are retained. No automatic evidence or history deletion occurs.

Owner settings use exact previous-digest comparison, private content-addressed backups and atomic replacement. Unrelated settings survive. External configuration changes cannot be overwritten by stale source approval. Active cases hold shared configuration leases across processes. Source operations preserve the current case and export state. Private source/configuration/update history is excluded from Git publication.

This is data updating, not a full application/module installer or full TUF implementation. Independent anti-snapshot rollback anchoring, compromised-key recovery, multi-source correlation, all-vendor adapters, kernel attestation and power-loss qualification remain open. Atomicity/durability depends on the storage stack. These checks do not prove absence of spyware.

## Validation

Tests cover actual HTTPS fixtures, private-address/redirect blocking, signature-before-payload ordering, license/expiry/hash/rollback rejection, download bounds, cancellation, interrupted publication/retry, concurrent configuration writers, source/configuration leases, single-use/expired approval, changed-key rejection and preserved settings/state. Browser tests cover success/failure, explicit fingerprint/license confirmation, manual download, offline-only controls, offline chooser cancellation, network failure with preserved data health, accessibility and invalid saved settings recovery. Actual engine isolation/session tests are separate gates; source-management tests require no phone operations.

## Offline maintenance inbox

For the selected offline enrollment, `refresh-active-ioc` looks first in
`incoming/ioc` beside the owner configuration. In a portable installation
this is `~/Guard/workspace/incoming/ioc`. The verified release channel
can place a signed package there. Only when this directory is absent does
Guard look in `incoming` under the enrolled source's store root. An invalid
first inbox stops that attempt. With neither inbox present, the result is
`NO_APPROVED_REMOTE`.

For manual delivery, use the offline file picker or stage `metadata.json`,
`metadata.sig` (base64) and `package.json` together in a private directory
on the same filesystem. Rename the complete directory into the intended
empty inbox location in one operation. Keep the previous activation intact.

The inbox check itself uses local files. The surrounding maintenance task
can still contact GitHub and public sources. A matching signed header returns
`UP_TO_DATE` only if the installed snapshot still loads. Historical indicators
can remain stale. Check the collection dates separately from the last download
and the `mobile_catalog` comparison. ClamAV mobile hashes and YARA rules have
their own verification and update results.
