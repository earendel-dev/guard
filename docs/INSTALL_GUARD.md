# Install Guard on Ubuntu or Windows with WSL 2

Use a regular account on Ubuntu 24.04 for 64-bit Intel or AMD systems.
Windows launchers expect a WSL 2 distribution named `Ubuntu-24.04` with
WSLg for the desktop. Check the name and version in PowerShell with
`wsl.exe --list --verbose`. [WSL setup](https://learn.microsoft.com/windows/wsl/install)

Alpha 15 uses a new publisher key. An older installation cannot accept
the new key automatically. Keep your previous cases and their keys safe.
Use a fresh Ubuntu user account or a separate Ubuntu installation for
Alpha 15 if you need to keep your old installation.

## Choose and verify a portable ZIP

- **Online** uses Ubuntu repositories for missing packages. On the first
  install it downloads and verifies the Linux ADB client from Google's
  Platform Tools 37.0.3 archive.
- **Offline** includes Ubuntu packages and uses Ubuntu ADB on a fresh
  installation. It requires valid database snapshots for disconnected setup.
  Both kits include the analysis tools and dated detection data.

Obtain the matching ZIP checksum and publisher fingerprint through a trusted
channel. Compare the SHA-256 before opening any script. Replace `FILE.zip`
with your download name in `sha256sum FILE.zip` on Ubuntu or
`Get-FileHash .\FILE.zip -Algorithm SHA256` in PowerShell.

Extract **all files** into a new folder. Keep its contents unchanged. The
installer verifies the signed inventory, including the list of file names.
On Windows, extract to a local drive. For the command-line steps below,
open Ubuntu and change to the extracted directory, for example
`cd /mnt/c/Users/NAME/Downloads/Guard`.

## Install and launch

| Environment | Install and launch | Open again | Remove |
| --- | --- | --- | --- |
| Ubuntu desktop | Run `bash "./Install Guard.sh"` in the extracted folder | **Guard** in Applications | **Remove Guard** in Applications |
| Windows with WSL 2 | Double-click **Install.cmd** | **Open.cmd** | **Remove.cmd** |

Ubuntu needs Python 3, APT, dpkg and OpenSSL to start setup. Run the
installer as the account that will use Guard. It asks for permission to
use `sudo` if Ubuntu packages are missing. It installs Guard under
`~/Guard` in Ubuntu. You can also launch it there with `~/Guard/Guard`.
See the [quick start](../packaging/linux/START.md).

### Expired ClamAV database

The corrected installer in this checkout can update an expired ClamAV
database during setup when the other required checks pass. It verifies
the installed files, runs FreshClam against a temporary profile, and
rechecks readiness before selecting the profile. An unrelated failure
or integrity stop still blocks installation.

- **Online kit with the corrected installer** — retry normal setup with
  internet access. The installer requests a vendor refresh automatically
  when needed.
- **Offline kit, staying offline** — obtain a newer signed kit with a
  current snapshot. No network access is needed for setup with valid data.
- **Offline kit, connecting for the refresh** — if you approve a vendor
  download, run the following in Ubuntu from the extracted folder. Replace
  `FINGERPRINT` with the independently verified 64-digit hexadecimal
  SHA-256 fingerprint of the publisher's raw Ed25519 public key.

```sh
python3 -I -B ./install-guard.py . --publisher-fingerprint FINGERPRINT --install --portable --refresh-clamav &&
  ~/Guard/Guard
```

## Before a check

Open **Engine readiness** and choose **Check local readiness**. Review
**Intelligence databases** for the active source, coverage dates and expiry.
A verified file check does not run a scan. See [engine setup](ENGINE_READINESS.md)
and [database updates](INTELLIGENCE_MANAGER.md).

Use **Check a backup or open a case** for saved materials. **Check phone**
requires the owner's authorization and an available Android connection.
USB permissions and [USB forwarding into WSL](https://learn.microsoft.com/windows/wsl/connect-usb)
are separate setup steps. Windows controls WSL 2. Use an independently
verified Linux environment for high-risk acquisition. A report with no
findings cannot rule out spyware.

## When updates run

Close Guard and leave Ubuntu running while maintenance completes.

- With an active `guard-portable.timer`, systemd schedules maintenance for
  13:20 local Ubuntu time with up to five minutes of random delay. The
  persistent timer can catch up after downtime. The launcher also checks
  for a missed run on normal exit at or after 13:20.
- Without an active user timer, including WSL sessions without systemd,
  the launcher checks on every normal exit. A successful run that day
  suppresses another scheduled attempt. With Guard closed, run
  `~/Guard/Guard --maintenance` in Ubuntu to retry a due check. This
  command also respects the daily success marker.

Guard reads public releases from GitHub over HTTPS. No GitHub account
or CLI is required. A failed channel check can still leave independent
vendor checks available.

Guard checks a fresh signed release index before reusing the cached
`~/Guard/workspace/.guard-channel.zip` by its SHA-256. A selected application
takes effect on the next launch. Check **Engine readiness** or inspect
`~/Guard/workspace/engine-maintenance-last.json` for the latest recorded
attempt. Check the timestamp and individual components. A successful daily
run may still report a source as unavailable or awaiting review.

| Update result | What it covers |
| --- | --- |
| `guard_application` | Selected build and embedded ESET, Zimperium and Talos file catalogs |
| `clamav_data` and `mobile_hashes` | Vendor databases and separately verified mobile hashes |
| `yara_family_rules` | Reviewed signed rules shared by YARA and YARA-X |
| `ioc_data` and `mobile_catalog` | Active signed indicators and a separate comparison of public collections |
| `official_release_checks` | Upstream versions and rule revisions. Changes such as a new YARA Forge release require review before use. |

A package marked `UP_TO_DATE` may still contain historical indicators. Review
`PARTIAL`, `SOURCE_UNAVAILABLE` and `REVIEW_REQUIRED` separately.
For an offline upgrade, close Guard and repeat setup from a newer signed
kit in a new directory. The managed installer preserves cases and keys.
Custom profiles use the [individual signed update tools](OFFLINE_UPDATES.md).

## Remove the portable installation

Close Guard. Export what you need and preserve the corresponding keys
separately. Confirm removal only if you intend to delete the installation,
local cases and keys in `~/Guard`. Exported copies, the extracted kit,
GitHub login, shared Ubuntu packages and the WSL distribution remain.

## Maintainers using the standalone Debian directory

The separate signed Debian directory includes a PowerShell helper. Its
system installation is distinct from the portable ZIP workflow. From
that verified directory, use one command for your platform with the
independently trusted fingerprint.

**Ubuntu**

```sh
python3 install-guard.py . --publisher-fingerprint FINGERPRINT --install
```

**Windows PowerShell**

```powershell
& '.\Install Guard in Ubuntu.ps1' -PublisherFingerprint FINGERPRINT -Install
```

Open **Guard** from Ubuntu or **Guard (Ubuntu)** from the Windows desktop
if the helper created the shortcut.
