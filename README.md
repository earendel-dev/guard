![Guard — Check your phone for signs of spyware on Android and iOS](assets/guard.svg)

<p align="center"><strong>Alpha 13</strong> &nbsp; &middot; &nbsp; Ubuntu 24.04 LTS &nbsp; &middot; &nbsp; Windows with WSL 2 &nbsp; &middot; &nbsp; Intel / AMD 64-bit</p>

<p align="center">
  <a href="https://github.com/earendel-dev/guard/releases/download/v0.1.0-alpha.15/Guard-Ubuntu-WSL2-online.zip"><img src="assets/online.svg" alt="Download online installer (265 MiB)" width="258"></a>
  &nbsp;
  <a href="https://github.com/earendel-dev/guard/releases/download/v0.1.0-alpha.15/Guard-Ubuntu-WSL2-offline.zip"><img src="assets/offline.svg" alt="Download offline installer (410 MiB)" width="258"></a>
</p>

<p align="center"><a href="https://github.com/earendel-dev/guard/releases/tag/v0.1.0-alpha.15">Release notes</a> &nbsp; &middot; &nbsp; <a href="https://github.com/earendel-dev/guard/releases/download/v0.1.0-alpha.15/SHA256SUMS">SHA-256 checksums</a> &nbsp; &middot; &nbsp; <a href="#privacy-and-removal">Privacy and removal</a></p>

**Worried someone might be monitoring your phone?** Guard looks for traces of known spyware on an Android device or in a supported Android or iPhone backup. The checks run on your computer. Your phone data stays with you.

The report shows what Guard found, where it found it and what it couldn't check.

> [!IMPORTANT]
> A match is a clue worth investigating. It doesn't prove someone is watching you. An empty report can't rule out monitoring either. This private alpha is for evaluation.

## Get started

Choose **Online** for most computers. Choose **Offline** to bring the Ubuntu dependencies with you. Both downloads include the same scanners and dated detection data.

1. Download one installer and [check the ZIP](#verify-your-download).
2. Extract **all files** into a new folder.
3. Follow the row for your computer. Use your regular Ubuntu account.

| Your computer | First launch | Open again | Remove |
| --- | --- | --- | --- |
| Ubuntu 24.04 desktop | Right-click **Install Guard.sh** and choose **Run as a Program** | **Guard** in Applications | **Remove Guard** in Applications |
| Windows with WSL 2 | Double-click **Install.cmd** | **Open.cmd** | **Remove.cmd** |

If Ubuntu opens a text editor, enable **Properties > Permissions > Allow executing file as program**. Setup may request administrator approval for missing Ubuntu packages.

Windows needs [WSL 2](https://learn.microsoft.com/windows/wsl/install) with Ubuntu-24.04 and graphical app support. You can start with a saved backup. Connecting a physical phone may require [USB forwarding](https://learn.microsoft.com/windows/wsl/connect-usb).

## What Guard checks

| Area | What you can inspect |
| --- | --- |
| Android | Read-only device information, saved AndroidQF collections, APK signatures and app metadata |
| iOS | Supported saved backups, extracted files and selected diagnostic records |
| Files and indicators | MVT, YARA, YARA-X, ClamAV and signed mobile indicators |
| Reports | Findings linked to evidence, missing inputs, incomplete checks and database dates |

## When ClamAV reaches a limit

Choose **Run extended scan** or **Not now**. Guard can retry unfinished checks on saved Android files. For imported Android and iOS copies, Guard repeats the full offline analysis in a separate case. The phone can stay disconnected. The extra time applies only to this run.

## Resume an Android file check

Open the saved case section and choose **Retry ClamAV** or **Resume all file checks**. Select the original Android case and its key. Guard skips completed checks and saves the new results in a separate supplement. You can include the latest supplement and its key on the next pass. Keep the original case and any supplements together with their separate keys.

A file scan interrupted after the checkpoint can resume if the saved inputs are intact. The phone can stay disconnected. Use full reanalysis to check everything again with updated definitions.

## Updates

Guard checks official sources and this private release channel daily. Close Guard to let maintenance run. The private channel needs GitHub CLI signed in to an account with access. The scanner can use installed data offline while it remains valid.

| Status | Meaning |
| --- | --- |
| **Up to date** | The installed version matches the latest verified package. |
| **Stale** | The source contains older indicators. A recent download does not change their age. |
| **Partial** | Some inputs or checks are missing. Review the coverage details. |
| **Review required** | A newer upstream version needs approval before automatic installation. |

## Privacy and removal

Guard keeps the application, engines, cases and keys in **~/Guard**. Update checks use public source identifiers and release metadata. They do not upload phone contents or reports.

**Export anything you need before removing Guard.** Close the application and use the removal option above. Confirming deletes the managed folder, including local cases and keys, and removes the matching shortcuts and timer. Copies you exported, downloaded ZIPs, shared system packages, your GitHub login and Ubuntu itself remain separate.

## Verify your download

<details>
<summary>Show verification commands and publisher fingerprint</summary>

Compare the result with the matching entry in [SHA256SUMS](https://github.com/earendel-dev/guard/releases/download/v0.1.0-alpha.15/SHA256SUMS). For the offline kit, change online to offline in the filename.

**Ubuntu**
```bash
sha256sum Guard-Ubuntu-WSL2-online.zip
```

**Windows PowerShell**
```powershell
Get-FileHash .\Guard-Ubuntu-WSL2-online.zip -Algorithm SHA256
```

The installer checks the signed inventory. Confirm the publisher fingerprint independently before relying on a new distribution.

`12b7ea55d25d0055cecac240817dfa12c93a1ea8d7bc82a112f8031cc25ded07`

</details>

---

This repository distributes signed builds. The automatic update ZIP, JSON files and GitHub-generated source archives are not first-time installers.
