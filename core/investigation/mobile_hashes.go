package investigation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/process"
)

type MobileHashesResult struct {
	Status   string `json:"status"`
	Sequence uint64 `json:"sequence,omitempty"`
}

var mobileHashLine = regexp.MustCompile(`^([0-9a-f]{64}):\*:Guard\.Mobile\.(Amnesty|MVT|Echap)\.([0-9a-f]{16}):73$`)

// RefreshMobileHashes never replaces vendor signatures or activates a mixed catalog.
func RefreshMobileHashes(ctx context.Context, c Config) (MobileHashesResult, error) {
	var result MobileHashesResult
	if c.IOC == nil || c.PythonSandbox == nil || !filepath.IsAbs(c.ConfigPath) || configurationIntegrityBlocked(c) {
		return result, errors.New("mobile hash maintenance unavailable")
	}
	dir := filepath.Join(filepath.Dir(c.ConfigPath), "incoming", "hashes")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return MobileHashesResult{Status: "NO_APPROVED_REMOTE"}, nil
	}
	if real, e := filepath.EvalSymlinks(dir); e != nil || real != dir {
		return result, errors.New("unsafe mobile hash inbox")
	}
	m, e := process.MobileManifest(dir)
	if e != nil {
		return result, e
	}
	now := time.Now().UTC()
	active, e := database.LoadIOC(ctx, c.IOC.Database, now)
	if e != nil || active.Activation.Sequence != m.Sequence || active.Activation.SHA256 != m.Catalog || !m.Expires.After(now) {
		return result, errors.New("mobile hash catalog does not match the verified IOC package")
	}
	idx := -1
	for i, x := range c.NativeEngines {
		if x.Kind == "clamav" {
			if idx != -1 {
				return result, errors.New("duplicate ClamAV")
			}
			idx = i
		}
	}
	if idx < 0 {
		return MobileHashesResult{Status: "NOT_ENROLLED"}, nil
	}
	engine := c.NativeEngines[idx]
	if _, e = clamVendorRules(engine); e != nil {
		return result, e
	}
	old, e := process.MobileHashSet(engine.AdditionalRules)
	if e != nil {
		return result, e
	}
	if len(old) == 0 {
		return MobileHashesResult{Status: "NOT_ENROLLED"}, nil
	}
	same := true
	for _, r := range old {
		if digest, err := integrity.Digest(r.Path); err != nil || digest != r.SHA256 {
			return result, errors.New("existing mobile hash data changed")
		}
		same = same && r.SHA256 == m.Files[filepath.Base(r.Path)]
	}
	result.Sequence = m.Sequence
	if same {
		result.Status = "UP_TO_DATE"
		return result, nil
	}
	root, release, e := lockYaraUpdateDirectory(c, "mobile-hashes")
	if e != nil {
		return result, e
	}
	defer release()
	stage, e := os.MkdirTemp(root, "signed-")
	if e != nil {
		return result, e
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	proof, e := integrity.ReadFileBounded(filepath.Join(dir, "hashes.json"), 16<<10)
	if e != nil {
		return result, e
	}
	if e = os.WriteFile(filepath.Join(stage, "hashes.json"), proof, 0600); e != nil {
		return result, e
	}
	var next []process.NativeRules
	for _, r := range engine.AdditionalRules {
		if r.Format != "hsb" {
			next = append(next, r)
		}
	}
	seen := map[string]bool{}
	for _, label := range []string{"Amnesty", "Echap", "MVT"} {
		name := "mobile-" + strings.ToLower(label) + ".hsb"
		data, err := integrity.ReadFileBounded(filepath.Join(dir, name), 8<<20)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != m.Files[name] {
			return result, errors.New("mobile hash file mismatch")
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			fields := mobileHashLine.FindStringSubmatch(line)
			if fields == nil || fields[2] != label || fields[3] != fields[1][:16] || seen[fields[1]] {
				return result, errors.New("invalid mobile hash row")
			}
			seen[fields[1]] = true
		}
		path := filepath.Join(stage, name)
		if e = os.WriteFile(path, data, 0600); e != nil {
			return result, e
		}
		next = append(next, process.NativeRules{Path: path, Format: "hsb", SHA256: m.Files[name]})
	}
	engine.AdditionalRules = next
	engine.Version = strings.Split(engine.Version, ", mobile SHA256 ")[0] + fmt.Sprintf(", mobile SHA256 %d", m.Sequence)
	probe := engines.ScanCaptured(ctx, *c.PythonSandbox, engine, map[string][]byte{"fixture.txt": []byte("guard inert hash compatibility probe\n")}, now)
	if probe.Status != "COMPLETED" || len(probe.Artifacts) != 1 || len(probe.Findings) != 0 || configurationIntegrityBlocked(c) {
		return result, errors.New("mobile hash compatibility check failed")
	}
	current, e := database.LoadIOC(ctx, c.IOC.Database, time.Now().UTC())
	if e != nil || current.Activation.SHA256 != m.Catalog || current.Activation.Sequence != m.Sequence || !m.Expires.After(time.Now()) {
		return result, errors.New("catalog changed before hash activation")
	}
	keep = true
	if e = persistClamEnrollment(ctx, c, idx, engine); e != nil {
		return result, e
	}
	result.Status = "UPDATED"
	return result, nil
}
