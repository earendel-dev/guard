package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/configuration"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/modules"
	workers "github.com/earendel-dev/guard/modules"
)

type IOCWorkerRefreshResult struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// RefreshIOCWorker probes the bundled matcher before changing its enrollment.
// The probe uses fixed fixture digests and does not open the active database.
func RefreshIOCWorker(parent context.Context, c Config) (IOCWorkerRefreshResult, error) {
	var result IOCWorkerRefreshResult
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 ||
		c.IOC == nil || c.PythonSandbox == nil || c.ConfigSHA256 == "" || !filepath.IsAbs(c.ConfigPath) {
		return result, errors.New("IOC worker refresh requires a protected unprivileged Linux amd64 configuration")
	}
	if path, err := filepath.EvalSymlinks(c.ConfigPath); err != nil || path != c.ConfigPath {
		return result, errors.New("IOC worker refresh requires a canonical configuration path")
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	defer cancel()
	sample, err := integrity.SampleFileLimit(ctx, c.IOC.Script, 1<<20)
	if err != nil || sample.SHA256 != c.IOC.SHA256 {
		return result, errors.New("active IOC worker failed verification")
	}
	if workers.MatchesDigest("ioc", c.IOC.SHA256) {
		return IOCWorkerRefreshResult{"UP_TO_DATE", iocWorkerVersion, c.IOC.SHA256}, nil
	}
	switch c.IOC.SHA256 {
	case iocV13Digest, iocV13CRLFDigest, iocV12Digest, iocV12CRLFDigest, iocV11Digest, iocV11CRLFDigest, iocV10Digest, iocV10CRLFDigest, iocV09Digest, iocV09CRLFDigest, iocV08Digest, iocV08CRLFDigest, iocV07Digest, iocV07CRLFDigest, iocV06Digest, iocV06CRLFDigest, iocV03Digest, iocV05Digest, iocV05CRLFDigest:
	default:
		return result, errors.New("the enrolled IOC worker has no reviewed upgrade path")
	}
	root := filepath.Join(filepath.Dir(c.ConfigPath), "ioc-worker-updates")
	if !disjointSourceStorage(root, c) {
		return result, errors.New("IOC worker update storage overlaps case or key storage")
	}
	if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root || integrity.RestrictDirectory(root) != nil {
		return result, errors.New("invalid private IOC worker update directory")
	}
	release, err := configuration.TryMaintenanceLock(filepath.Join(root, "refresh.lock"))
	if err != nil {
		return result, err
	}
	defer release()
	source, err := workers.Source("ioc")
	if err != nil {
		return result, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(source))
	script := filepath.Join(root, "ioc-"+digest+".py")
	if err = stageBundledWorker(ctx, script, digest, source); err != nil {
		return result, err
	}
	key := strings.Repeat("a1", 32)
	bundle := json.RawMessage(fmt.Sprintf(`{"objects":[{"type":"indicator","id":"inert-fixture","pattern":"[file:hashes.sha256 = '%s']"}]}`, key))
	probe, err := modules.RunIOCWithFiles(ctx, c.Python, c.PythonSHA256, script, digest, c.PythonSandbox, bundle,
		map[string]string{"log": key}, map[string]string{"log": strings.Repeat("c3", 32)}, map[string]string{"marker.apk": key, "other.apk": strings.Repeat("b2", 32)}, time.Now().UTC())
	if err != nil || probe.Status != "COMPLETED" || probe.Supported != 1 || len(probe.Findings) != 1 || probe.Findings[0].Artifact != "marker.apk" {
		return result, errors.Join(errors.New("IOC worker did not pass the isolated compatibility check"), err)
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	data, err := integrity.ReadFileBounded(c.ConfigPath, 1<<20)
	if err != nil {
		return result, err
	}
	var owner struct {
		IOC map[string]json.RawMessage `json:"ioc"`
	}
	if json.Unmarshal(data, &owner) != nil || owner.IOC == nil {
		return result, errors.New("invalid owner IOC enrollment")
	}
	owner.IOC["script"], _ = json.Marshal(script)
	owner.IOC["sha256"], _ = json.Marshal(digest)
	if _, err = persistOwnerFields(ctx, c, map[string]any{"ioc": owner.IOC}); err != nil {
		return result, err
	}
	return IOCWorkerRefreshResult{"UPDATED", iocWorkerVersion, digest}, nil
}
