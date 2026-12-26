package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/integrity"
	workers "github.com/earendel-dev/guard/modules"
)

const (
	yaraXPreviousVersion = "1.24.0"
	yaraXPreviousSHA256  = "491d487a1fcb527e9e9059337e4cf6db671ae4e3f01c0e5fc74dcaa2d94c8a90"
	yaraXReviewedSHA256  = "987e4a9f4c5558b14c248ddbca6cdb795ff573598fee873837f0f4d5bc8d0f7a"
)

// RefreshYaraX verifies the reviewed archive and the enrolled rules together
// in the regular isolated scanner before publishing new runtime pins.
func RefreshYaraX(parent context.Context, c Config, candidate string) (YaraRefreshResult, error) {
	var result YaraRefreshResult
	index, err := yaraMaintenanceEngine(c, "yara-x")
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	engine := c.NativeEngines[index]
	if !engines.ReviewedYaraXScript(engine.ScriptSHA256) {
		return result, errors.New("YARA-X adapter is not the reviewed first-party worker")
	}
	script, err := integrity.SampleFileLimit(ctx, engine.Script, 1<<20)
	if err != nil || script.SHA256 != engine.ScriptSHA256 {
		return result, errors.New("active YARA-X adapter failed verification")
	}
	current, err := integrity.SampleFileLimit(ctx, engine.Runtime.Archive, 128<<20)
	if err != nil || current.SHA256 != engine.Runtime.SHA256 {
		return result, errors.New("active YARA-X runtime failed verification")
	}
	currentRuntime := engine.Version == engines.ReviewedYaraXVersion && current.SHA256 == yaraXReviewedSHA256
	currentWorker := workers.MatchesDigest("yara-x", engine.ScriptSHA256)
	if currentRuntime && currentWorker {
		return YaraRefreshResult{"UP_TO_DATE", engines.ReviewedYaraXVersion, yaraXReviewedSHA256}, nil
	}
	if !currentRuntime && (engine.Version != yaraXPreviousVersion || current.SHA256 != yaraXPreviousSHA256) {
		return YaraRefreshResult{Status: "NO_REVIEWED_TRANSITION"}, nil
	}
	root, release, err := lockYaraUpdateDirectory(c, "yara-x")
	if err != nil {
		return result, err
	}
	defer release()
	if !currentRuntime {
		archive := filepath.Join(root, "yara-x-"+engines.ReviewedYaraXVersion+".tar")
		if err := stageReviewedUpdateFile(ctx, candidate, archive, yaraXReviewedSHA256, 128<<20); err != nil {
			return result, err
		}
		engine.Runtime.Archive, engine.Runtime.SHA256 = archive, yaraXReviewedSHA256
		engine.Version = engines.ReviewedYaraXVersion
	}
	if !currentWorker {
		source, err := workers.Source("yara-x")
		if err != nil {
			return result, err
		}
		digest, err := workers.Digest("yara-x")
		if err != nil {
			return result, err
		}
		engine.Script, engine.ScriptSHA256 = filepath.Join(root, "yara-x-worker-"+digest+".py"), digest
		if err := stageBundledWorker(ctx, engine.Script, digest, source); err != nil {
			return result, err
		}
	}
	if err := verifyYaraCompatibility(ctx, c, engine, root); err != nil {
		return result, err
	}
	if configurationIntegrityBlocked(c) {
		return result, errors.New("owner profile has an integrity stop")
	}
	if err := updateNativeEnrollment(ctx, c, index, func(fields map[string]json.RawMessage) error {
		var runtime map[string]json.RawMessage
		if json.Unmarshal(fields["runtime"], &runtime) != nil || runtime == nil {
			return errors.New("invalid owner YARA-X runtime enrollment")
		}
		runtime["archive"], _ = json.Marshal(engine.Runtime.Archive)
		runtime["sha256"], _ = json.Marshal(yaraXReviewedSHA256)
		fields["runtime"], _ = json.Marshal(runtime)
		fields["version"], _ = json.Marshal(engine.Version)
		fields["script"], _ = json.Marshal(engine.Script)
		fields["script_sha256"], _ = json.Marshal(engine.ScriptSHA256)
		return nil
	}); err != nil {
		return result, err
	}
	return YaraRefreshResult{"UPDATED", engine.Version, yaraXReviewedSHA256}, nil
}
