package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
	"sort"
)

// These exact, public Android file fingerprints travel with the signed Guard
// executable. Do not use an app name or a certificate as a file hash.
const mobileRevision = "b32ec0c4fba9c45421d72749fe09ae8b703d318f"
const mobileSource = "https://github.com/eset/malware-ioc/tree/" + mobileRevision + "/"
const mobileNotice = `Copyright (c) 2014-2018 ESET spol. s r.o.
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
`

var mobileHashes = map[string]string{
	"0cb41557841ff6f314c398250a165706e0b18f93674a7c12f4489018a1661673": "aridspy",
	"7aac86b914b56baebf002e4f4ab93f5145be77fe99fcba8bb2845b1058bb203e": "aridspy",
	"f4ddfd426440829bcbbbe789cb0c18fa3a23798eb5643f1c88b7986390b3d648": "aridspy",
	"cace16a3ef7594ac9881a5a3baa3426b30a4d8c5f0f5caf378946f6ca72a4868": "aridspy",
	"47430361b57ffdb0384353178e5a46af50595a4adb7474fa19951c7fb7a2868f": "aridspy",
	"d6140ef329f2a8f141a05055b1d583a40dc9f5b26b00c63c72c7ebd82fa3c7ec": "aridspy",
	"ddb91e692d0276684ac1a8af5f9ce5215fe53175c5918ce76906d45cfc2c7a03": "aridspy",
	"6290d860b12c4981180f1acba8277dcd6ff7c50b811c267b80044f32126f8055": "aridspy",
	"19df327e7c0ffe8bd883f044c3906424cefe893d50a0d5386e8445668d2dd1e4": "aridspy",
	"750886cf50faa37df1b9eb4ae48af1758d35badf8269242e310ec4db1ac1d6e5": "aridspy",
	"b696f443fa40dbbb775ade3645c9e7ab0976dc14d9b36d5ab0851ab39a20999e": "aridspy",
	"914b290675a688bb63ff147104b170afffd1c20e602ede16c45e40d03381ea7d": "aridspy",
	"89ea177e5043876829228a5b5f736b43b8215480ab646592be808d2708f8c9b0": "aridspy",
	"20505a62147fa01fd4e66fd9568725189899456083e17d9a895aeb8274290139": "aridspy",
	"a4e74f74e675a08fdf8e0b55d5da59af8f1c67a2820c97ba6c6790b29589663d": "aridspy",
	"caf0a39318cfc1e65eae773a28de62ce08b7cf1b9d4264e843576165411e2a84": "gravityrat",
	"4ebdfa738ef74945f6165e337050889dfa0aad61115b738672bbeda648a59dab": "gravityrat",
	"e9edf3dce24f4e5057f56a3a68c8f4bc3528158e4431be64c031b7a738b312ab": "gravityrat",
	"db7a1c352c7d1ac75e0ba31b71cf4b0e3304a22b8d0d636fa80b5d5095be1e00": "promptspy",
	"11f5c91d24c9d1eee16dacacfb9160e299544c1a854af92f79daf88364cea0b6": "promptspy",
	"4ee3b09dd9a787ebbb02a637f8af192a7e91d4b7af1515d8e5c21e1233f0f1c7": "promptspy",
	"468eed1131e4b562ae32ff2734d9feb37c9b8e2097df05431867279614c8502a": "promptspy",
	"d076268a34eb62ba17aaf3cfb244998bd3a1a9a4c1ca98d21944d94da30f42a8": "promptspy",
	"6a3f0bf6739ee69012b4c2b61e43a2ce7c7d9ee145b4efe0395961e08e3beac7": "promptspy",
	"067d5dbbd24f988f0c945a08556dec3a1c789398ae46842038ea96a9b2384427": "promptspy",
	"b420b96e0d76702f51ba0e3364da881aaf766e00538059e58fec6b7676a68e6c": "promptspy",
	"299ae5afdf4338e1e5d68656c67719346277deae20d9d013079244302040db7e": "promptspy",
	"e18683bc061e888f158c9a3a7478615df2d7daae1952a072d7f549cd1c1e326a": "prospytospy",
	"24e3d017c22fe89c63334a3c7f26b8dafaafaf16830d0ea2f8bc9d6eb42f77cd": "prospytospy",
	"4ec51c329e8dab681bc6fb89d8c25021ed2ad9949bd16391a838bde8e56540fd": "prospytospy",
	"dc55df39a7824a455690022b373875d3eb7680c1b961efe38d73c7fa2e57d6bc": "prospytospy",
	"a6a6667d99d6d8dced329ce6e77c172a3b6c20cc67b18938b82fa0c1401c47d5": "prospytospy",
	"80acf871a81bf657e632dd7699e7bdfa32aba9485a804fd7de39659cd5c21d89": "prospytospy",
	"506e9bc94341137bdf835baa7ace980d4c9125583dd6b108d6225a07b09e78bf": "prospytospy",
	"42f28501f3e6be38c0ce4ff2a5bfa2dfe3c56f99ed81804de54cba3bc26a5025": "prospytospy",
	"70a44a185497df02ab80b94ec0731ea361ac54858b064c5f44a72272768a30b1": "prospytospy",
	"021afbc4c9ae7c4bc7499dd38c9858ba7b717d99596a41dcd5d371c93a52c2b4": "prospytospy",
	"72419339f73fc6e62774c70085b75b3440d3268db2baa9946153d0e06445506b": "prospytospy",
	"545b228aeb9e2163fa028d6ff5604e50c82779f8e9ca914b2167dd4f62440322": "prospytospy",
	"42c20ef7913d596a475c108c0ed372995ec04b5a710b0f51cfc749e409bbc625": "spyloan",
	"97c1ede53312b5efc3f9e929cdcef4fee9ae54ed9123a256df85c1ac901922f5": "spyloan",
	"81f41a2d788eb728385c6689b6664848791a10d153db3e057eb20e9d80b9ff60": "spyloan",
	"2014f0655875b62b563cc030eb5f57537625e377efa6ffbda35acd07017c673d": "spyloan",
	"8f8ce7916a849f58dd74069a1028a19732fc4c454b7fff84b40d4ac07d1edb7e": "spyloan",
	"5d5547cfe902188803301152433ceedbbf31b6f7be97141078e97d5f3c986fb4": "spyloan",
	"04ce3c28a1bdd079a8d6707ea2c4b526a6ee735935dce194ce1d1f4ecc2b58ed": "spyloan",
	"4732c4d8e51a7bed9cfaf0d69868b0e72175a658175d219cc9d04cffa1dacf3c": "spyloan",
	"2ae44078807edae58fb6d383f86e6e5db62262fd7b830d7f430702bc56b5c055": "spyloan",
	"c65298b6cd5a1769c747a0c7fb589ffa12fdf832b64787283953eaa57b65bc1c": "spyloan",
	"40f13c6b1a5a750cc41af5f401d1772c38406c59c178dd22ad25d6513a6158bf": "spyloan",
	"65ad85202c229b138c60233c756d0953a8b0538f43e82728fc809d7345c55004": "spyloan",
	"9eb13898532f4521961c5a5a1382cd0b96dfe40196371628b1792678b900b6db": "spyloan",
	"bb75c4b61de2bca0ad5477e9882bded6dbcea6731844d863145d3806a6035fcb": "spyloan",
	"bd1b03b7a268e9c13b24bc7fc1b21ef76c0bd834ff8f04d6e0b8e8d6fa5a20b9": "spyloan",
	"da9641b884ef1ee3ac513feeb71c237c7e54f3e32a8dea1ece524fcb94aa78ab": "spyloan",
	"d3d7af119747d8730fa85c1284f4c6de9ecb6cdec9b713a077e1ac964778eed3": "spyloan",
	"c547fc04afad7538be1c638019867145dabf630afc2eba1ece7f972892598a65": "vajraspy",
	"ba9aeb87025ba26e7a54fe38f97bf28b72b1dac069e9fa6624a195a599c4b0ae": "vajraspy",
	"9115408ab7227f30cb6d3f785c208377b31da208171def1c3ec4d81c6f833585": "vajraspy",
	"2fdb7c4430660cb49547ac2828a631810d4e3d245a6501ce00825faa169cb7d0": "vajraspy",
	"55dd05f02ead336c99d491fa7a9945cf8f113215c5147710874be68fde519cd5": "vajraspy",
	"5672e8d711be744869e811ebbf90b511abf025eb1dfe2372d2e60ac4b825d3d0": "vajraspy",
	"35f52cb5085cc58e8d005d249bfcaa17244f1be3147780e1ac64990006db2ccc": "vajraspy",
	"64b2a100e8ca305d7362eeb4858694156d676989b8c6d6d8d01cdebe84dafc7b": "vajraspy",
	"0757de1fd165f72a084f955dc3fe45480a92b18b6153e116d1992586ca8ccd02": "vajraspy",
	"0c7afefe507ace767217dd91bdb68b06947ca668559f025425baae2afb4fff6c": "vajraspy",
	"1f744fcc5b503328e8707c93f36904d17d2a71db3aa948803c98a5d54160b878": "vajraspy",
	"1e2c03876cb0a4dfb588be0de5bffd11aff57d556dbfb8a92793470ab3c66038": "vajraspy",
	"c06f8c3fd23ae7124cc06eb63c0411418715bf99d3c9fa66525790b2b4c61858": "vajraspy",
}

func mobileFileMatches(files map[string]string) []model.Finding {
	var hits []model.Finding
	for name, digest := range files {
		if group, ok := mobileHashes[digest]; ok {
			hits = append(hits, model.Finding{ID: fmt.Sprintf("eset-%x", sha256.Sum256([]byte(name+"|"+digest)))[:29], Severity: "REVIEW", Title: "File matches a published ESET Android indicator", Detail: fmt.Sprintf("SHA-256 %s matches %s. Verify the file and its installation history. The match alone cannot establish active monitoring.", digest, mobileSource+group+"/samples.sha256"), Artifact: name})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Artifact < hits[j].Artifact })
	return hits
}

func recordMobileFiles(r *model.Report, v *vault.Vault, prefix string, files map[string]string) error {
	if len(files) == 0 {
		return nil
	}
	matches := mobileFileMatches(files)
	path := prefix + ".mobile-hashes.json"
	data, err := json.Marshal(map[string]any{"schema": 1, "source": mobileSource, "license": mobileNotice, "rules": len(mobileHashes), "files": len(files), "matches": matches})
	if err != nil {
		return err
	}
	if err = v.Put(path, data); err != nil {
		return err
	}
	tool := "guard-mobile-hashes/1"
	r.Checks = append(r.Checks, model.Check{ID: prefix + "-mobile-hashes", Status: "COMPLETED", Tool: tool, Artifact: path, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), HashCoverage: &model.HashCoverage{Files: len(files), Indicators: len(mobileHashes), Matches: len(matches), Revision: mobileRevision}, Reason: fmt.Sprintf("Compared %d available file digests with %d historical ESET Android indicators. This check covers only the supplied files.", len(files), len(mobileHashes))})
	appendAssessedFindings(r, matches, model.FindingAssessment{Tool: tool, Source: "ESET malware-ioc", SourceVersion: mobileRevision, AnalysisArtifact: path, Classification: model.ConfirmedIndicatorMatch, Match: "EXACT", ConfidenceRationale: "The SHA-256 of a preserved file matches the published sample.", FalsePositive: "A stored copy need not have been installed or running."})
	return recordResearchFiles(r, v, prefix, files)
}
