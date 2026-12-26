# Guard for Ubuntu 24.04 and Windows with WSL 2

Check the ZIP's SHA-256 against a checksum from your trusted distributor.
Extract **all files** into a new folder. Keep that folder unchanged.

Use a regular Ubuntu account on a 64-bit Intel or AMD PC. Guard installs
in `~/Guard`. Setup asks before using `sudo` for missing Ubuntu packages.

| System | Install and open | Reopen | Remove |
| --- | --- | --- | --- |
| Ubuntu desktop | Run `bash "./Install Guard.sh"` in the extracted folder | **Guard** in Applications | **Remove Guard** in Applications |
| Windows with WSL 2 and WSLg | Extract to a local Windows folder and double-click **Install.cmd** | **Open.cmd** | **Remove.cmd** |

The Windows launchers use the distribution named `Ubuntu-24.04`.
You can also open Guard from Ubuntu with `~/Guard/Guard`.

## If setup reports an expired ClamAV database

The online installer can download and verify a fresh database. For a
disconnected install, use a newer offline kit with valid databases.
The offline kit includes Ubuntu packages. If you agree to connect for
a ClamAV update, open Ubuntu in the extracted folder, replace
`FINGERPRINT` with the publisher fingerprint from your trusted source,
and run this command.

```sh
python3 -I -B ./install-guard.py . --publisher-fingerprint FINGERPRINT --install --portable --refresh-clamav
```

Alpha 15 uses a new publisher key. An older installation cannot accept
the new key automatically. Keep your previous cases and their keys safe.
Use a fresh Ubuntu user account or a separate Ubuntu installation for
Alpha 15 if you need to keep your old installation.

## First check and updates

Review **Engine readiness** and **Intelligence databases**. You can
check a saved backup without USB. For a connected Android phone, WSL
needs USB forwarding. Windows controls WSL. Use an independently
verified Linux environment for high-risk work. A report with no findings
cannot rule out spyware.

Close Guard to allow updates. The daily task checks official sources
and the public GitHub release channel. When the systemd user timer is inactive,
Guard checks on normal exit. To retry a due check, run
`~/Guard/Guard --maintenance` in Ubuntu with Guard closed.

No GitHub account is required to check for updates.
Review component results individually. A current package can still
contain older indicators.

## Removal deletes local cases and keys

Close Guard. Export what you need and keep the matching keys separately.
Confirm removal only if you intend to delete everything in `~/Guard`.
Exports, downloaded kits, shared Ubuntu packages, GitHub login and the WSL
distribution remain.
