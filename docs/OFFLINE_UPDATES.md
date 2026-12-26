# Signed offline data updates

On Ubuntu 24.04, the signed distribution kit is the common installer and
update path for Guard, its reviewed engines and its database snapshots.
The online and offline kits differ in how they supply Ubuntu dependencies.
For a distribution-managed installation, the installer checks the Debian
version and publisher, enrolls a verified profile for the next launch, and
retains old profile directories. It activates newer indicator snapshots
through the existing signed store to keep publisher trust and history.
Newer installed tools and databases remain selected when a kit contains an
older revision. Cases and keys remain in their existing workspace.
[Installation guide](INSTALL_GUARD.md)

Explicit publisher-key transitions retain the enrolled root and verify both old
and new signatures. See KEY_ROTATION for cutover sequences,
historical receipt proofs and the separate CLI command. Descriptor re-enrollment
does not replace the root.

The `install-update` store accepts opaque signed data and retains older
versions. The application commands below use separate ledgers for staging
and owner selection. Full TUF roles and external rollback anchoring remain
future work. [The Update Framework specification](https://theupdateframework.github.io/specification/latest/).

Metadata is UTF-8 JSON with `schema: 1`, a strictly increasing positive `sequence`, UTC `expires`, payload `sha256`, nonempty `license`, and the exact enrolled `component`. The signature is Ed25519 over those exact metadata bytes. The trust key and signature CLI files use base64 encoding; the public key is 32 bytes after decoding. Payloads are bounded to 32 MiB, metadata to 64 KiB. IOC packages have an additional 16 MiB limit.

```text
guard-cli -command install-update -update-root OWNER_PRIVATE_ROOT -component SOURCE_ID -trust-key VERIFIED_PUBLIC_KEY.txt -metadata METADATA.json -signature METADATA.sig -input PAYLOAD.bin
guard-cli -command update-status -update-root OWNER_PRIVATE_ROOT -component SOURCE_ID -trust-key VERIFIED_PUBLIC_KEY.txt
```

Use a separate CLI store root per enrolled component. The Go Store API also supports a bounded explicit registry of multiple component keys. Keys are not fetched from an update or inferred from a URL. `update-status` verifies current signature, content hash and expiry before returning version metadata; it does not print or execute the payload.

OS locks serialize independent Core processes and are automatically released on process death. A synchronized immutable blob is written first. A same-directory state replacement commits its high-water sequence, active digest and accepted publisher-signed receipt together. Previously accepted blobs and failed pre-commit files remain preserved. After a failed activation the old selection remains current; a safe retry verifies existing content rather than overwriting it. State corruption, unknown stored publishers and missing state in a nonempty store fail closed. Receipt history is bounded, with no automatic deletion when its limit is reached.

The store root has owner-only permissions on Linux and protected owner/SYSTEM DACLs on Windows. Windows replacement requests write-through; actual power-loss guarantees depend on the filesystem/hardware. POSIX durability similarly depends on a correct underlying filesystem and storage stack. A malicious host can restore an entire old state snapshot; local persistence is not an independent monotonic trust anchor. Accepted activation receipts are retained in state. The managed IOC service also retains public update-attempt outcomes and private previous status versions; see [INTELLIGENCE_MANAGER.md](INTELLIGENCE_MANAGER.md). The generic CLI remains a data-store API, not the full application update lifecycle.

Verification: Go tests cover restart rollback, corrupt ledger/payload, unknown publisher, expiry, simultaneous Store instances, cancelled lock waits, interruption before activation, exact old-blob preservation and kernel lock release after a child process is killed. `tools/verify_offline_updates.py --cli PATH --work work` additionally installs two inert versions through separate CLI processes, rejects an older signed version and verifies that no payload executed. These results do not constitute a full TUF or power-loss certification.

## Stage a signed Guard application update

`tools/prepare_application_update.py` assembles an offline package from a
reviewed clean local build and an independently held Ed25519 signing key.
The signed package names the platform, build commit, version, exact sizes
and digests of the desktop, CLI and license. It carries expiring signed
metadata and a monotonic sequence. The private key is held separately.

```sh
python3 tools/prepare_application_update.py BUILD_DIRECTORY NEW_PACKAGE_DIRECTORY \
  --signing-key PRIVATE_RAW_KEY --sequence 2 --expires FUTURE_UTC_TIMESTAMP
guard-cli -command stage-application-update -input PACKAGE_DIRECTORY \
  -update-root OWNER_UPDATE_DIRECTORY -trust-key REVIEWED_PUBLIC_KEY.txt \
  -installed-sequence 1
guard-cli -command application-update-status -update-root OWNER_UPDATE_DIRECTORY \
  -trust-key REVIEWED_PUBLIC_KEY.txt -installed-sequence 1
```

Use an existing empty absolute directory for the first staging operation.
Keep it outside the package and case storage. Under WSL, use a private
directory on the Linux filesystem for the update store. Supply the known
installed sequence independently of the incoming package. Guard binds the signed
manifest to the format and platform of the two clean Go builds, then saves
the files in a versioned staging directory and records the signature in a
private rollback ledger. Duplicate identical packages reuse verified bytes.
An interrupted staging run can retry. Previous builds stay in their own
directories. Removing the ledger while builds are present blocks staging.

### Select a reviewed build for the next launch

From `application-update-status`, review the version, platform, source commit
and manifest digest. Select the exact reviewed sequence and digest together.

```sh
guard-cli -command select-application-update -update-root OWNER_UPDATE_DIRECTORY \
  -trust-key REVIEWED_PUBLIC_KEY.txt -installed-sequence 1 \
  -application-sequence 2 -application-manifest-sha256 REVIEWED_MANIFEST_DIGEST
```

Selection rechecks the package and records its signed manifest in a separate
rollback ledger. The running application is unaffected. Staging a newer
package leaves the previous selection in place. Subsequent launches verify
the selected binaries and their signed hashes locally. The publisher's
metadata expiry governs new selections, so an already accepted build can
still be started offline after that expiry.

For the development launchers and installed Debian launcher, set
`GUARD_APPLICATION_UPDATE_ROOT` and `GUARD_APPLICATION_TRUST_KEY` to the
absolute reviewed paths after the initial CLI selection. Optionally set
`GUARD_APPLICATION_INSTALLED_SEQUENCE` to an independently known baseline
for later selections. The launcher uses the selected application and
preserves the existing configuration and operator controls.

In subsequent desktop sessions, open **Guard updates** in Settings. Choose
the folder containing the signed package, review the verified version, and
select **Use on next launch**. That selection binds the exact staged
sequence and manifest digest. Closing and reopening from the same launcher
starts the selected build. The Live environment does not offer the desktop
application update path. When the selected package or its ledger cannot be
verified, the launcher reports the error. With neither setting the launcher
opens the bundled build. The selected-build path ships no remote application
release feed.
