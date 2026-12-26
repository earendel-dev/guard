package investigation

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

// A reviewed launcher can require the complete Linux detection profile.
// Keep the requirement outside the module configuration so an erased module
// entry cannot downgrade the launcher's policy on the next start.
func checkRequiredModules(parent context.Context, c Config) error {
	if !protectedModulesRequired() {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	snapshot, err := inspectReadiness(ctx, c, runtime.GOOS+"/"+runtime.GOARCH, false)
	if err != nil {
		return err
	}
	return verifyProtectedProfile(ctx, c, snapshot)
}

func verifyProtectedProfile(ctx context.Context, c Config, snapshot ReadinessSnapshot) error {
	if err := requireVerifiedModules(snapshot); err != nil {
		return err
	}
	if err := requireClamAVPair(c); err != nil {
		return err
	}
	cert, err := integrity.SampleFileLimit(ctx, clamCertPath, 1<<20)
	if err != nil || cert.SHA256 != c.ClamAVRefresh.VendorCertSHA256 {
		return fmt.Errorf("required ClamAV vendor certificate failed verification")
	}
	return verifySelectedYaraRules(ctx, c)
}

func protectedModulesRequired() bool {
	return os.Getenv("GUARD_REQUIRE_MODULES") == "1"
}

func requireClamAVPair(c Config) error {
	if c.ClamAVRefresh != nil && c.ClamAVRefresh.VendorCertSHA256 != "" {
		for _, engine := range c.NativeEngines {
			if engine.Kind != "clamav" {
				continue
			}
			if _, err := clamVendorRules(engine); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("required ClamAV vendor enrollment must contain main, daily and the certificate pin")
}

func requireVerifiedModules(snapshot ReadinessSnapshot) error {
	required := []string{"adb", "posture", "ioc", "mvt", "apk-signatures", "yara", "yara-x", "clamav"}
	states := make(map[string]EngineReadiness, len(snapshot.Engines))
	for _, engine := range snapshot.Engines {
		states[engine.ID] = engine
	}
	if _, configured := states["disk-image-files"]; configured {
		required = append(required, "disk-image-files")
	}
	var blocked []string
	for _, id := range required {
		engine, found := states[id]
		switch {
		case !found:
			blocked = append(blocked, id+" (not recorded)")
		case engine.State == "FILES_VERIFIED" && engine.Reason == "FILES_ONLY":
		case (id == "mvt" || id == "ioc") && engine.State == "PARTIAL" && engine.Reason == "DATABASE_AGED":
			// Signed historic indicators remain usable under their reviewed
			// policy. The case continues to report that coverage as partial.
		default:
			blocked = append(blocked, fmt.Sprintf("%s (%s)", id, engine.Reason))
		}
	}
	if len(blocked) != 0 {
		return fmt.Errorf("required module verification failed: %s", strings.Join(blocked, ", "))
	}
	return nil
}
