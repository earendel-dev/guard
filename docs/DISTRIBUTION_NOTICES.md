# Guard Alpha 15 · Third-party notices and source code

[Public source and build scripts](https://github.com/earendel-dev/guard/tree/v0.1.0-alpha.15) · [Release files](https://github.com/earendel-dev/guard/releases/tag/v0.1.0-alpha.15) · [Guard license, AGPL-3.0-only](https://github.com/earendel-dev/guard/blob/v0.1.0-alpha.15/LICENSE)

Use Guard only for defensive investigations with the data owner's free,
explicit and informed consent. Explain what you will examine, the privacy
risks, who will have access, and how long you will keep the data and how you
will dispose of it. Obtain consent before collecting or analyzing any data,
including a saved backup. [MVT License 1.1, section 3.0](https://license.mvt.re/1.1/)
requires this consent for use of MVT, AndroidQF and larger works that include
the covered software.

Guard's license covers Guard's own code. Each independent tool, library,
rule set and data collection retains its own terms. The versions below
identify the Alpha 15 build inputs. The signed kit manifest identifies its
files. The installed profile records the active engines and data, which can
change after an update.

## Program and analysis tools

The Debian package contains Guard's license, `THIRD_PARTY_NOTICES.txt`,
`SBOM.spdx.json` and `package-provenance.json` under `usr/share/doc/guard/`.
These records cover the application and its Go and UI dependencies,
including [Wails 2.17.0](https://github.com/wailsapp/wails/tree/v2.17.0)
and [React and React DOM 19.3.1](https://github.com/facebook/react/tree/v19.3.1).
The engine profile has separate dependencies. See the release's
`guard-0.1.0-alpha.15-component-sources.zip` for upstream source archives
and their origin and checksum records. The separate `third-party-licenses.zip`
in each installer contains upstream notices and their source URLs.

| Component | Source and terms |
| --- | --- |
| [MVT 2026.12.17](https://github.com/mvt-project/mvt/tree/420534b5211484a226fa109bfc49c7a0aecc2f84) and [AndroidQF 1.8.3](https://github.com/mvt-project/androidqf/tree/472203c2395f7b07502d1f16b22a4d2900e35dda) | [MVT License 1.1](https://license.mvt.re/1.1/) governs the covered source. Download [MVT source](https://github.com/mvt-project/mvt/archive/420534b5211484a226fa109bfc49c7a0aecc2f84.tar.gz) and [AndroidQF source](https://github.com/mvt-project/androidqf/archive/472203c2395f7b07502d1f16b22a4d2900e35dda.tar.gz) free of charge. If you redistribute an executable, keep the notices, make the matching source including your modifications available under the same license and tell recipients how to obtain it. See sections 3.1–3.4. The [Android collector](https://github.com/mvt-project/androidqf/blob/472203c2395f7b07502d1f16b22a4d2900e35dda/android-collector/LICENSE) has its own MIT notice. |
| [ClamAV 1.5.5 source archive](https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.tar.gz) | The profile uses `clamscan`, `libclamav`, `libclammspack`, `libclamunrar` and `libclamunrar_iface`. See [GPL v2](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/COPYING.txt), [library notices](https://github.com/Cisco-Talos/clamav/tree/clamav-1.5.5/COPYING), [libclammspack](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclammspack/COPYING.LIB) and [UnRAR](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.5/libclamunrar/license.txt). UnRAR allows inclusion in other software but prohibits using its source to build RAR-compatible archivers or recreate RAR compression. |
| [YARA 4.6.0](https://github.com/VirusTotal/yara/tree/6d47342e825e59f5d8f20874d0778332bcec83a6) and [YARA-X 1.25.0](https://github.com/VirusTotal/yara-x/tree/ae2d36586f36726d268d634437ec23c701d941f2) | The [YARA](https://github.com/VirusTotal/yara/blob/6d47342e825e59f5d8f20874d0778332bcec83a6/COPYING) and [YARA-X](https://github.com/VirusTotal/yara-x/blob/ae2d36586f36726d268d634437ec23c701d941f2/LICENSE) engines use BSD-3-Clause. Retain the copyright notices, conditions and disclaimers when redistributing binaries. Rule authors set separate terms. |
| Filesystem readers | [pytsk3 20261210 source](https://files.pythonhosted.org/packages/01/7b/1363215532dbc61925d28ff565daf8e1395ec86589b136819c74b4cd77c0/pytsk3-20261210.tar.gz) and [libfsapfs-python 20261030 source](https://files.pythonhosted.org/packages/ac/23/1f7d36a45d63f6dbd32e3e170a3e4c651bd70dc55e4717929a1ec891922c/libfsapfs_python-20261030.tar.gz). The runtime retains the wheels' license files. Check the Apache, Sleuth Kit, talloc and LGPL/GPL terms for the native code in each wheel. |
| Python runtimes | [APK verifier dependencies](https://github.com/earendel-dev/guard/blob/v0.1.0-alpha.15/requirements/apk-signatures-linux-py312.lock) include [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/#files), [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/#files) and [pycparser 3.12](https://pypi.org/project/pycparser/3.12/#files). The [MVT environment](https://github.com/earendel-dev/guard/blob/v0.1.0-alpha.15/requirements/mvt-linux-py312.lock) independently pins [cryptography 50.0.0](https://pypi.org/project/cryptography/50.0.0/#files). Keep the license metadata and native dependency notices with each runtime. |

## System packages and Android tools

The online installer obtains missing system packages from Ubuntu. The
offline dependency archive contains Ubuntu 24.04 packages for amd64. A
fresh offline installation uses Ubuntu's ADB. Online portable installation
downloads [Platform-Tools 37.0.3](https://developer.android.com/tools/releases/platform-tools)
directly from Google. The [Android SDK terms](https://developer.android.com/studio/terms)
and licenses of the individual components apply.

Each Ubuntu package has its own terms. See the [Canonical policy, sections
1–3](https://canonical.com/legal/intellectual-property-policy) and
`/usr/share/doc/<package>/copyright`. For a particular binary, use its
source package name and source version to identify the matching `.dsc`,
original source and Ubuntu packaging files in the [Ubuntu source archive](https://archive.ubuntu.com/ubuntu/pool/).
The optional [Java verifier inventory](https://github.com/earendel-dev/guard/blob/v0.1.0-alpha.15/core/process/apksigner.sha256)
includes parts of [OpenJDK 21.0.13.1+2-1~24.04.1](https://launchpad.net/ubuntu/+source/openjdk-21/21.0.13.1+2-1~24.04.1)
and [apksigner and libapksig-java 31.0.2-1ubuntu1](https://launchpad.net/ubuntu/+source/android-platform-tools-apksig/31.0.2-1ubuntu1).
Their package notices apply even when only some files are included.
The component source archive lists the Ubuntu source packages and versions
for all 257 binary packages in the offline dependency archive.

For downloadable binaries covered by [GPL v2, section 3](https://spdx.org/licenses/GPL-2.0-only.html),
one distribution option is to offer equivalent access to the complete
corresponding source at the same download location. Include matching
patches and build and installation scripts. A package list, checksums and
links to upstream sites alone do not fulfill that option. Preserve the
rights to modify and relink libraries where applicable under the LGPL.

## Signatures and mobile indicators

The ClamAV snapshot contains **main 63, daily 28222 and bytecode 339**.
Each database archive carries its own GPL v2 text. See the [ClamAV
signature documentation](https://docs.clamav.net/manual/Signatures.html).
Guard keeps its derived mobile hash rules separate from the vendor databases.

The [mobile catalog inventory](https://github.com/earendel-dev/guard/blob/v0.1.0-alpha.15/knowledge/references/mobile-ioc-review-2026-12-14.json)
identifies all 20 collections, their titles, original paths, revisions and
SHA-256 digests. Guard combines the STIX bundles, removes duplicate objects
and derives mobile file-hash and YARA rules from selected indicators.

- [Amnesty International Security Lab](https://github.com/AmnestyTech/investigations/tree/3d8f248a0d015f183724ae7d096a5c46a8bb5fc7)
  published the Pegasus, Android mercenary spyware, Wintego Helios and
  NoviSpy indicators under [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/).
  The rule set also includes its [NoviSpy YARA rules](https://github.com/AmnestyTech/investigations/blob/3d8f248a0d015f183724ae7d096a5c46a8bb5fc7/2024-12-16_serbia_novispy/novispy.yara).
- [Échap](https://github.com/AssoEchap/stalkerware-indicators/blob/426156175adc84af7fbdd41486c046f9ecb40436/generated/stalkerware.stix2)
  published its Android and iOS stalkerware and watchware indicators under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [MVT indicators](https://github.com/mvt-project/mvt-indicators/tree/3dac5fbdf7b2a501b47291fd1acea064f72080ec)
  provide the other 15 collections. Copyright (c) 2022 MVT.
  The [MIT license for the data](https://github.com/mvt-project/mvt-indicators/blob/3dac5fbdf7b2a501b47291fd1acea064f72080ec/LICENSE)
  is independent of the MVT software license.

## ESET mobile file indicators

[Source](https://github.com/eset/malware-ioc/tree/b32ec0c4fba9c45421d72749fe09ae8b703d318f) — AridSpy, GravityRAT, PromptSpy, ProSpy/ToSpy, SpyLoan and VajraSpy SHA-256 lists.

Copyright (c) 2014-2018 ESET spol. s r.o.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Research fingerprints

[Zimperium zLabs](https://github.com/Zimperium/IOC/blob/679fba958fbdd1ffb40dd3fd4d5865f77abff4b4/README.md)
permits downloading and integrating indicators for defensive purposes such
as mobile threat hunting. Guard extracts SHA-256 values from selected
Android sample lists for local matching. © 2025 Zimperium, Inc. All rights
reserved. Zimperium supplies these indicators without a guarantee of
accuracy or completeness. The published terms do not expressly grant
general redistribution rights to the lists. Consult the publisher before
redistributing the data.

[Cisco Talos](https://github.com/Cisco-Talos/IOCs/tree/2d8f2e0b47c399c882ef6a94cd38154deba607e3)
publishes indicators under [CC0 1.0](https://github.com/Cisco-Talos/IOCs/blob/2d8f2e0b47c399c882ef6a94cd38154deba607e3/LICENSE).
Guard extracts file hashes from collections that include non-Android
campaigns. Multiple publishers can describe the same file. Investigate
any match before drawing conclusions about a device.
