package investigation

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	workers "github.com/earendel-dev/guard/modules"
)

// Versions and archive identities are part of the reviewed release, not
// selected by network metadata. Future releases add a reviewed transition.
const (
	mvtBaseVersion           = "2026.11.23"
	mvtBaseSHA256            = "dd6a537fab87a3b59ed6db3262e39f9590c0a58fdaf308230279873f84a466d6"
	mvtNextVersion           = modules.MVTReviewedVersion
	mvtNextSHA256            = modules.MVTReviewedSHA256
	mvtNovemberVersion       = "2026.11.30"
	mvtNovemberSHA256        = "b86c7535c34b8ed9bb26f2c808a1bca042b45297650f6d9e00eb8d3a675854d2"
	mvtPriorWorker           = "13ecbbdf574777ea54495bf5fe1ec4ae21989fd7db80179a211e2b8a683ec795"
	mvtPriorWorkerCRLF       = "8de37596d510e16378a5dd0f2a2363844d0080c603c38de56e36c23c266002af"
	mvtTimelineWorker        = "8bead68d37b5123d71c8b639616b3e8d431a9cec92d2225633817154522e10ea"
	mvtTimelineWorkerCRLF    = "96a9f1c5a7cdb456f683cf528357ccdebf893d311011949edeec952f2f88ef86"
	mvtBackupWorker          = "1b5740f6047b0e0f91e085489bed556d0497b47f104b98f14ff26a64223c5bec"
	mvtBackupWorkerCRLF      = "a5206eb99319c2800073925cd5ad54c1b9a4b8d490ce124e19379ea977b7524c"
	mvtBrowserWorker         = "82444d4c8a95a43a38752e9f9f91df70cb9b247bec8f86e3d56d4885c77961a2"
	mvtBrowserWorkerCRLF     = "76714babf16b7eda383e39e3871e06fbe82a3a6068364b79e088d8ebbf526e5b"
	mvtSafariWorker          = "4d97fa301e904a66ef026189ec6c56c44410dce87d74d961364c523771e56978"
	mvtBackupMetadataWorker  = "6a8401b26ac350b99411669a5d4ead52098068a88a11353df46da93afad31c0c"
	mvtFilesystemWorker      = "b72d9006587394404844e5bd879342779a719c57aa13d44815fd3c721f0476fa"
	mvtArchiveWorker         = "f6eb01a2aa9b5725e42b11c3e00d5c5b63041aafc1108627b010f8a470b628ed"
	mvtLogTimeWorker         = "0c24adcfac1c15536bb1d514da055448ddfbaf635c75fa7b731f3eeb783bb121"
	mvtStorageWorker         = "a04502a015de910853d17eda8737921b93a2cb18b8450e3bc41f39d4e10b8a64"
	mvtProcessWorker         = "53eb21e75a8f7a58d239db4dfc1d67b07cdc6fec3289cad371809d63bf940215"
	mvtPriorInventoryWorker  = "cc830b985a9198aaea4ceab302fdf6060b68b9b9666c8851dd115e9f258af0e0"
	mvtMetadataWorker        = "2d3717f5b24219ba5d33d92b01988458f545a3452e8db3f58d21150175783ce1"
	mvtMetadataWorkerCRLF    = "10928ca9aae19cdee9acded492390652c3d320da26592a10323cc12e07d2bf36"
	mvtAPKWorker             = "34dfca73e57597ff6b19718c94e8dcd1edcfc3d9169523c685855e5e7fc04379"
	mvtAPKWorkerCRLF         = "08c570c1c92a73449812a69086897d499ad2539618ae4d8c3bb75ff5c639aaaa"
	mvtIOSOutputWorker       = "fbd0da62f285a0317310f4dc2103af3d878a8e42e0192f232e02132f977dcd9e"
	mvtIOSOutputWorkerCRLF   = "df963755f335054f87a891cbf3b1cf5e655908245268c90b098775970c1ba368"
	mvtPreCertWorker         = "b47e5fb5129091af27d6794b434945a6b6a54431c0180110e2c25eb1a51b1a58"
	mvtPreCertWorkerCRLF     = "45d8d7a37b7680636bb34ca961900ed78153fce45a246aa4748e0e6780a69ae9"
	mvtExtendedIOCWorker     = "2f969815b70225663597014cd64429582cc2104088fa3e42072c952a7d595ae2"
	mvtExtendedIOCWorkerCRLF = "8fe4b8eae4176dc21244c70f3adb2a7bd025b527b7a4145fbacbb0a938aa27eb"
)

type MVTRefreshResult struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

const mvtUpgradeProbe = `{
	"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42",
	"objects":[{
		"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42",
		"created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z",
		"valid_from":"2026-11-27T00:00:00Z","name":"Inert compatibility marker",
		"pattern_type":"stix","pattern":"[app:id = 'org.guard.updatefixture']"
	},{
		"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c43",
		"created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z",
		"name":"Inert domain compatibility marker","pattern_type":"stix","pattern":"[domain-name:value = 'guard.invalid']"
	}]
}`

// RefreshMVT verifies a deterministic candidate before enabling it. The
// compatibility probe takes no input from the owner's device, cases or IOC store.
func RefreshMVT(parent context.Context, c Config, candidatePath string) (MVTRefreshResult, error) {
	result := MVTRefreshResult{}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.MVT == nil || c.PythonSandbox == nil || c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return result, errors.New("MVT refresh requires an enrolled unprivileged Linux amd64 owner profile")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	path, err := filepath.EvalSymlinks(c.ConfigPath)
	if err != nil || path != c.ConfigPath {
		return result, errors.New("MVT refresh requires a canonical owner configuration path")
	}
	source, err := workers.Source("mvt")
	if err != nil {
		return result, err
	}
	bundled := fmt.Sprintf("%x", sha256.Sum256(source))
	switch c.MVT.SHA256 {
	case bundled, "1f7f96f7e34805a9a10e979acc8b327555aee62bba3ba82440205b8b9f701fbc", "2f0b4d78c44b65be53efb6427a1d5aa1eeafad675af5e020815a715d2c9b84ed", mvtPreCertWorker, mvtPreCertWorkerCRLF, mvtPriorWorker, mvtPriorWorkerCRLF, mvtTimelineWorker, mvtTimelineWorkerCRLF,
		mvtBackupWorker, mvtBackupWorkerCRLF, mvtBrowserWorker, mvtBrowserWorkerCRLF, mvtSafariWorker, mvtBackupMetadataWorker,
		mvtFilesystemWorker, mvtArchiveWorker, mvtLogTimeWorker, mvtStorageWorker, mvtProcessWorker, mvtPriorInventoryWorker,
		mvtMetadataWorker, mvtMetadataWorkerCRLF, mvtAPKWorker, mvtAPKWorkerCRLF, mvtIOSOutputWorker, mvtIOSOutputWorkerCRLF, mvtExtendedIOCWorker, mvtExtendedIOCWorkerCRLF:
	default:
		return result, errors.New("MVT adapter is not the reviewed first-party worker")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	script, err := integrity.SampleFileLimit(ctx, c.MVT.Script, 1<<20)
	if err != nil || script.SHA256 != c.MVT.SHA256 {
		return result, errors.New("active MVT adapter failed verification")
	}
	current, err := integrity.SampleFileLimit(ctx, c.MVT.Runtime.Archive, 128<<20)
	if err != nil || current.SHA256 != c.MVT.Runtime.SHA256 {
		return result, errors.New("active MVT runtime failed verification")
	}
	currentRuntime := c.MVT.Version == mvtNextVersion && current.SHA256 == mvtNextSHA256
	if currentRuntime && c.MVT.SHA256 == bundled {
		return MVTRefreshResult{"UP_TO_DATE", mvtNextVersion, mvtNextSHA256}, nil
	}
	november := c.MVT.Version == mvtNovemberVersion && current.SHA256 == mvtNovemberSHA256
	if !currentRuntime && !november && (c.MVT.Version != mvtBaseVersion || current.SHA256 != mvtBaseSHA256) {
		return result, errors.New("the enrolled MVT does not have a reviewed upgrade path")
	}
	root := filepath.Join(filepath.Dir(c.ConfigPath), "mvt-updates")
	if !disjointSourceStorage(root, c) {
		return result, errors.New("MVT update storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root || integrity.RestrictDirectory(root) != nil {
		return result, errors.New("invalid private MVT update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	config := *c.MVT
	if !currentRuntime {
		config.Version = mvtNextVersion
		config.Runtime.Archive = filepath.Join(root, "mvt-"+mvtNextVersion+".tar")
		config.Runtime.SHA256 = mvtNextSHA256
		if err := stageReviewedUpdateFile(ctx, candidatePath, config.Runtime.Archive, mvtNextSHA256, 128<<20); err != nil {
			return result, err
		}
	}
	if config.SHA256 != bundled {
		config.Script, config.SHA256 = filepath.Join(root, "mvt-adapter-"+bundled+".py"), bundled
		if err := stageBundledWorker(ctx, config.Script, config.SHA256, source); err != nil {
			return result, err
		}
	}
	probe, err := modules.RunMVT(ctx, c.Python, c.PythonSHA256, config, c.PythonSandbox, json.RawMessage(mvtUpgradeProbe), map[string]string{
		"properties": "[ro.product.model]: [Synthetic update control]\n",
		"packages":   "package:org.guard.updatefixture\n",
	})
	if err != nil || !probe.Executed || len(probe.Findings) != 1 || probe.Findings[0].Artifact != "packages.txt" {
		return result, errors.New("MVT candidate did not pass the isolated compatibility scan")
	}
	if err := probeMVTIntrusionTimeline(ctx, c, config); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := persistMVTEnrollment(ctx, c, config); err != nil {
		return result, err
	}
	return MVTRefreshResult{"UPDATED", mvtNextVersion, mvtNextSHA256}, nil
}

func stageBundledWorker(ctx context.Context, path, digest string, source []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".guard-worker-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(source)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return stageReviewedUpdateFile(ctx, file.Name(), path, digest, 1<<20)
}

func probeMVTIntrusionTimeline(ctx context.Context, c Config, config modules.MVTConfig) error {
	inputs, hashes := map[string]string{}, map[string]string{}
	archive, err := process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
		tw := tar.NewWriter(writer)
		for _, event := range []struct{ name, body string }{
			{"dns.txt", `{"dns_event":{"event_time":1000,"hostname":"guard.invalid","package_name":"org.guard.timeline","ip_addresses":["192.0.2.1"]}}`},
			{"connections.txt", `{"connect_event":{"event_time":2000,"ip_address":"192.0.2.1","package_name":"org.guard.timeline","port":443}}`},
		} {
			body := []byte(event.body + "\n")
			inputs[event.name], hashes[event.name] = event.name, fmt.Sprintf("%x", sha256.Sum256(body))
			if err := tw.WriteHeader(&tar.Header{Name: event.name, Size: int64(len(body)), Mode: 0400, Format: tar.FormatUSTAR}); err != nil {
				return err
			}
			if _, err := tw.Write(body); err != nil {
				return err
			}
		}
		return tw.Close()
	})
	if err != nil {
		return err
	}
	defer archive.Close()
	result, err := modules.RunMVTIntrusionLogs(ctx, c.Python, c.PythonSHA256, config, c.PythonSandbox,
		json.RawMessage(mvtUpgradeProbe), inputs, hashes, archive)
	if err != nil || !result.Executed || result.Intrusion == nil || result.Intrusion.NetworkTimeline == nil {
		return errors.New("MVT candidate did not pass the isolated timeline compatibility scan")
	}
	links := result.Intrusion.NetworkTimeline.Links
	if len(links) != 1 || links[0].DNS.Artifact != "dns.txt" || links[0].Connection.Artifact != "connections.txt" {
		return errors.New("MVT candidate did not cite the expected timeline originals")
	}
	return nil
}

func persistMVTEnrollment(ctx context.Context, c Config, mvt modules.MVTConfig) error {
	data, err := integrity.ReadFileBounded(c.ConfigPath, 1<<20)
	if err != nil {
		return err
	}
	var original struct {
		MVT map[string]json.RawMessage `json:"mvt"`
	}
	var runtime map[string]json.RawMessage
	if json.Unmarshal(data, &original) != nil || original.MVT == nil ||
		json.Unmarshal(original.MVT["runtime"], &runtime) != nil || runtime == nil {
		return errors.New("invalid owner MVT enrollment")
	}
	runtime["archive"], _ = json.Marshal(mvt.Runtime.Archive)
	runtime["sha256"], _ = json.Marshal(mvt.Runtime.SHA256)
	original.MVT["runtime"], _ = json.Marshal(runtime)
	original.MVT["version"], _ = json.Marshal(mvt.Version)
	original.MVT["script"], _ = json.Marshal(mvt.Script)
	original.MVT["sha256"], _ = json.Marshal(mvt.SHA256)
	_, err = persistOwnerFields(ctx, c, map[string]any{"mvt": original.MVT})
	return err
}

func stageReviewedUpdateFile(ctx context.Context, source, destination, digest string, limit int64) error {
	if !filepath.IsAbs(source) {
		return errors.New("reviewed update candidate requires an absolute path")
	}
	var err error
	if _, err = os.Lstat(destination); os.IsNotExist(err) {
		pending, err := os.CreateTemp(filepath.Dir(destination), ".engine-update-")
		if err != nil {
			return err
		}
		defer os.Remove(pending.Name())
		_, err = integrity.CopyVerified(ctx, source, digest, limit, pending)
		if err == nil {
			err = pending.Sync()
		}
		if err := errors.Join(err, pending.Close()); err != nil {
			return err
		}
		if err := os.Link(pending.Name(), destination); err != nil {
			return err
		}
		if err := syncDirectory(filepath.Dir(destination)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	sample, err := integrity.SampleFileLimit(ctx, destination, limit)
	if err != nil || sample.SHA256 != digest {
		return errors.New("staged engine file failed verification")
	}
	return nil
}
