package modules

import (
	"regexp"
	"strings"
)

var bootHeader = regexp.MustCompile(`^\[(?:persist\.)?sys\.boot\.reason\.history(?:_core)?\]: \[[a-zA-Z0-9_.:-]{1,64},[a-zA-Z0-9_.:-]{1,64},[0-9]{1,20}$`)
var bootNext = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64},[a-zA-Z0-9_.:-]{1,64},[0-9]{1,20}\]?$`)

// Keep the original snapshot untouched and escape embedded newlines only
// in complete, bounded boot histories in the derived MVT input.
func adaptBootHistories(raw string) (string, int) {
	if !strings.Contains(raw, "sys.boot.reason.history") {
		return raw, 0
	}
	var out strings.Builder
	count := 0
	for len(raw) > 0 {
		line, tail, ok := strings.Cut(raw, "\n")
		initial := strings.TrimSuffix(line, "\r")
		if ok && bootHeader.MatchString(initial) {
			rest := tail
			var group strings.Builder
			group.WriteString(initial)
			for n := 0; n < 15 && rest != ""; n++ {
				next, remaining, _ := strings.Cut(rest, "\n")
				if !bootNext.MatchString(strings.TrimSuffix(next, "\r")) {
					break
				}
				group.WriteString("\\n")
				group.WriteString(strings.TrimSuffix(next, "\r"))
				if strings.HasSuffix(strings.TrimSuffix(next, "\r"), "]") {
					line = group.String() + next[len(strings.TrimSuffix(next, "\r")):]
					tail = remaining
					ok = len(rest) > len(next)
					count++
					break
				}
				rest = remaining
			}
		}
		out.WriteString(line)
		if ok {
			out.WriteByte('\n')
		}
		raw = tail
	}
	return out.String(), count
}

// AQFSettings reads one assignment per physical line. Join only a complete,
// recognized OEM profile. Keep literal backslash-n markers in the derived
// input so nested fields cannot become independent Android settings.
// The captured bytes and the inputs for other analyzers stay untouched.
func adaptSecureProfiles(raw string) (string, int) {
	const header = "wifi_defaultap_profile=network={"
	if !strings.Contains(raw, header) {
		return raw, 0
	}
	var out strings.Builder
	count := 0
	for len(raw) > 0 {
		line, tail, lf := strings.Cut(raw, "\n")
		if lf && strings.TrimSuffix(line, "\r") == header {
			if profile, rest, ok := secureProfile(tail); ok {
				out.WriteString(header)
				out.WriteString(profile)
				raw = rest
				count++
				continue
			}
		}
		out.WriteString(line)
		if lf {
			out.WriteByte('\n')
		}
		raw = tail
	}
	return out.String(), count
}

func secureProfile(tail string) (string, string, bool) {
	var profile strings.Builder
	seen := map[string]bool{}
	for i := 0; i <= 5 && len(tail) > 0; i++ {
		line, rest, lf := strings.Cut(tail, "\n")
		line = strings.TrimSuffix(line, "\r")
		if line == "}" && len(seen) == 5 {
			profile.WriteString(`\n}`)
			if lf {
				profile.WriteByte('\n')
			}
			return profile.String(), rest, true
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || !lf || len(line) > 4096 || seen[name] || value == "" || strings.ContainsAny(value, "\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029{}") {
			break
		}
		switch name {
		case "    ssid", "    key_mgmt", "    eap", "    priority", "    vendor_spec_ssid":
			seen[name] = true
		default:
			return "", "", false
		}
		profile.WriteString(`\n`)
		profile.WriteString(strings.ReplaceAll(line, `\`, `\\`))
		tail = rest
	}
	return "", "", false
}
