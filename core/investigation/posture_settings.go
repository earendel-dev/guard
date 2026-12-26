package investigation

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
)

func postureSettingsChecks(settings modules.PostureSettings, hashes map[string]string, tool string) []model.Check {
	access := model.Check{ID: "android-accessibility-setting", Status: "NOT_AVAILABLE", Reason: "The enabled accessibility services setting was unavailable", Tool: tool}
	if hash := hashes["accessibility"]; hash != "" {
		access.Artifact, access.ArtifactSHA256 = "accessibility.txt", hash
		access.Status, access.Reason = "INCONCLUSIVE", "The captured accessibility setting could not be interpreted"
		switch settings.Accessibility.State {
		case "UNSET":
			access.Status, access.Reason = "COMPLETED", "Android returned null for the queried user's enabled accessibility services setting"
		case "REPORTED":
			access.Status = "COMPLETED"
			access.Reason = fmt.Sprintf("Android listed %d distinct service components for the queried user. See posture.json for the normalized identities.", len(settings.Accessibility.Components))
		case "PARTIAL":
			access.Status = "PARTIAL"
			access.Reason = fmt.Sprintf("Android listed %d distinct parsed service components and %d unrecognized entries. See posture.json for details.", len(settings.Accessibility.Components), settings.Accessibility.UnparsedEntries)
		}
	}
	debug := model.Check{ID: "android-usb-debugging-setting", Status: "NOT_AVAILABLE", Reason: "The global adb_enabled setting was unavailable", Tool: tool}
	if hash := hashes["security"]; hash != "" {
		debug.Artifact, debug.ArtifactSHA256 = "security.txt", hash
		debug.Status, debug.Reason = "INCONCLUSIVE", "The captured adb_enabled setting could not be interpreted"
		switch settings.USBDebugging.State {
		case "ENABLED":
			debug.Status, debug.Reason = "COMPLETED", "Android reported adb_enabled=1 at acquisition"
		case "DISABLED":
			debug.Status, debug.Reason = "COMPLETED", "Android reported adb_enabled=0 at acquisition"
		case "UNSET":
			debug.Reason = "Android returned null for adb_enabled. No enabled or disabled state was established."
		}
	}
	return []model.Check{access, debug}
}

func postureConfigurationChecks(result modules.Response, hashes map[string]string, tool string) []model.Check {
	checks := make([]model.Check, 0, len(result.Configuration)+len(result.NamespaceCoverage))
	for _, row := range result.NamespaceCoverage {
		check := model.Check{ID: "android-settings-" + row.Namespace + "-coverage", Status: "NOT_AVAILABLE", Tool: tool,
			Reason: "No complete captured settings namespace was available"}
		if hash := hashes["settings-"+row.Namespace]; hash != "" {
			check.Artifact, check.ArtifactSHA256 = "settings-"+row.Namespace+".txt", hash
			check.Status = row.State
			check.Reason = fmt.Sprintf("Parsed %d key=value records, %d duplicate key occurrences, %d unsupported lines and %d ambiguous keys. Only a fixed setting subset is interpreted in posture.json. Device-supplied values do not establish runtime enforcement.", row.ParsedEntries, row.DuplicateKeys, row.UnsupportedLines, row.AmbiguousKeys)
		}
		checks = append(checks, check)
	}
	for _, row := range result.Configuration {
		check := model.Check{ID: row.ID, Status: "NOT_AVAILABLE", Tool: tool, Reason: row.Detail}
		if hash := hashes["settings-"+row.Namespace]; hash != "" {
			check.Artifact, check.ArtifactSHA256 = "settings-"+row.Namespace+".txt", hash
			check.Status = "INCONCLUSIVE"
			switch row.State {
			case "REPORTED", "ENABLED", "DISABLED":
				check.Status = "COMPLETED"
			case "NOT_AVAILABLE", "NOT_APPLICABLE":
				check.Status = "NOT_AVAILABLE"
			}
		}
		checks = append(checks, check)
	}
	return checks
}

// Only compare exact package names in the same captured secure namespace.
// A listed provider is not evidence of use, identity, or malicious intent.
func overlappingRoles(result modules.Response, hashes map[string]string) []model.Finding {
	if hashes["settings-secure"] == "" {
		return nil
	}
	roles := map[string]map[string]bool{}
	for _, row := range result.Configuration {
		if row.Namespace != "secure" || row.State != "REPORTED" {
			continue
		}
		var packages []string
		switch row.Key {
		case "default_input_method", "enabled_notification_listeners":
			for _, component := range row.Components {
				if pkg, service, ok := strings.Cut(component, "/"); ok && service != "" {
					packages = append(packages, pkg)
				}
			}
		case "always_on_vpn_app":
			packages = []string{row.Value}
		default:
			continue
		}
		for _, pkg := range packages {
			if len(pkg) > 255 || !rolePackage.MatchString(pkg) {
				continue
			}
			if roles[pkg] == nil {
				roles[pkg] = map[string]bool{}
			}
			roles[pkg][row.Key] = true
		}
	}
	keys := make([]string, 0, len(roles))
	for pkg, list := range roles {
		if len(list) > 1 {
			keys = append(keys, pkg)
		}
	}
	sort.Strings(keys)
	var findings []model.Finding
	for i, pkg := range keys {
		var list []string
		for k := range roles[pkg] {
			list = append(list, k)
		}
		sort.Strings(list)
		findings = append(findings, model.Finding{ID: fmt.Sprintf("android-role-overlap-%d", i+1), Severity: "REVIEW", Title: "One package name appears in several sensitive Android settings", Artifact: "settings-secure.txt", Detail: pkg + " — " + strings.Join(list, ", ") + ". Verify the provider and its signer. A legitimate suite can have multiple roles. These settings do not establish access or surveillance."})
	}
	return findings
}

var rolePackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
