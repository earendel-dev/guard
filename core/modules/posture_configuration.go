package modules

import "errors"

var postureConfigurationKeys = map[string]string{
	"package_verifier_enable": "global", "verifier_verify_adb_installs": "global",
	"development_settings_enabled": "global", "http_proxy": "global",
	"global_http_proxy_host": "global", "global_http_proxy_port": "global", "global_proxy_pac_url": "global",
	"accessibility_enabled": "secure", "enabled_notification_listeners": "secure",
	"default_input_method": "secure", "always_on_vpn_app": "secure", "always_on_vpn_lockdown": "secure",
	"install_non_market_apps": "secure",
}

func validatePostureConfiguration(response Response) error {
	// Historical reviewed workers can omit this additive contract.
	if len(response.Configuration) == 0 && len(response.NamespaceCoverage) == 0 {
		return nil
	}
	if len(response.Configuration) != len(postureConfigurationKeys) || len(response.NamespaceCoverage) != 3 {
		return errors.New("posture configuration coverage inventory missing")
	}
	seen := map[string]bool{}
	for _, row := range response.Configuration {
		if namespace, ok := postureConfigurationKeys[row.Key]; !ok || namespace != row.Namespace || seen[row.Key] || row.ID != "android-config-"+row.Namespace+"-"+row.Key || len(row.Detail) == 0 || len(row.Detail) > 2048 || len(row.Value) > 2048 || len(row.Components) > 1024 {
			return errors.New("invalid posture configuration observation")
		}
		seen[row.Key] = true
		switch row.State {
		case "NOT_AVAILABLE", "INCONCLUSIVE", "UNSET", "ENABLED", "DISABLED", "REPORTED", "NOT_APPLICABLE":
		default:
			return errors.New("invalid posture configuration state")
		}
	}
	seen = map[string]bool{}
	for _, row := range response.NamespaceCoverage {
		if row.Namespace != "global" && row.Namespace != "secure" && row.Namespace != "system" || seen[row.Namespace] || row.ParsedEntries < 0 || row.DuplicateKeys < 0 || row.DuplicateKeys > row.ParsedEntries || row.UnsupportedLines < 0 || row.AmbiguousKeys < 0 || row.AmbiguousKeys > row.ParsedEntries {
			return errors.New("invalid posture namespace accounting")
		}
		seen[row.Namespace] = true
		switch row.State {
		case "NOT_AVAILABLE", "INCONCLUSIVE", "PARTIAL", "COMPLETED":
		default:
			return errors.New("invalid posture namespace state")
		}
	}
	return nil
}
