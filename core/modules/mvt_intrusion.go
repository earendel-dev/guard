package modules

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

type IntrusionLogFile struct {
	Path       string         `json:"path"`
	Artifact   string         `json:"artifact"`
	Status     string         `json:"status"`
	Lines      int            `json:"lines"`
	BlankLines int            `json:"blank_lines"`
	Events     map[string]int `json:"events"`
}

type IntrusionLogsSummary struct {
	Schema          int                       `json:"schema"`
	Files           []IntrusionLogFile        `json:"files"`
	Events          int                       `json:"events"`
	Duplicates      int                       `json:"duplicates"`
	UniqueEvents    map[string]int            `json:"unique_events"`
	TimestampSource string                    `json:"timestamp_source"`
	NetworkTimeline *IntrusionNetworkTimeline `json:"network_timeline,omitempty"`
}

type IntrusionNetworkTimeline struct {
	WindowMS            int                    `json:"window_ms"`
	DNSUsable           int                    `json:"dns_usable"`
	DNSUnusable         int                    `json:"dns_unusable"`
	ConnectionUnusable  int                    `json:"connection_unusable"`
	ConnectionUnmatched int                    `json:"connection_unmatched"`
	ConnectionAmbiguous int                    `json:"connection_ambiguous"`
	Matched             int                    `json:"matched"`
	LinksOmitted        int                    `json:"links_omitted"`
	Links               []IntrusionNetworkLink `json:"links"`
}

type IntrusionNetworkLink struct {
	Package    string          `json:"package"`
	Hostname   string          `json:"hostname"`
	IP         string          `json:"ip"`
	DNS        IntrusionLogRef `json:"dns"`
	Connection IntrusionLogRef `json:"connection"`
}

type IntrusionLogRef struct {
	Artifact string `json:"artifact"`
	Line     int    `json:"line"`
	TimeMS   int64  `json:"time_ms"`
}

var intrusionHostname = regexp.MustCompile(`^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?$`)

func validIntrusionTimeline(t *IntrusionNetworkTimeline, s *IntrusionLogsSummary) bool {
	if t.WindowMS != 120000 || t.Links == nil || len(t.Links) > 512 || t.LinksOmitted < 0 || t.LinksOmitted > t.Matched ||
		t.Matched-len(t.Links) != t.LinksOmitted || t.LinksOmitted > 0 && len(t.Links) != 512 {
		return false
	}
	for _, n := range []int{t.DNSUsable, t.DNSUnusable, t.ConnectionUnusable, t.ConnectionUnmatched, t.ConnectionAmbiguous, t.Matched} {
		if n < 0 || n > s.Events {
			return false
		}
	}
	if t.DNSUsable+t.DNSUnusable != s.UniqueEvents["dns_event"] ||
		t.Matched+t.ConnectionUnusable+t.ConnectionUnmatched+t.ConnectionAmbiguous != s.UniqueEvents["connect_event"] ||
		t.Matched > 0 && t.DNSUsable == 0 {
		return false
	}
	files := make(map[string]IntrusionLogFile, len(s.Files))
	for _, file := range s.Files {
		files[file.Artifact] = file
	}
	validRef := func(ref IntrusionLogRef, kind string) bool {
		file := files[ref.Artifact]
		return file.Events[kind] > 0 && ref.Line > 0 && ref.Line <= file.Lines && ref.TimeMS > 0 && ref.TimeMS < 4102444800000
	}
	var previous IntrusionLogRef
	connections := make(map[struct {
		artifact string
		line     int
	}]bool, len(t.Links))
	for _, link := range t.Links {
		ip, err := netip.ParseAddr(link.IP)
		gap := link.Connection.TimeMS - link.DNS.TimeMS
		if err != nil || ip.Zone() != "" || len(link.Package) > 255 || !apkManifestPackage.MatchString(link.Package) ||
			len(link.Hostname) > 253 || !intrusionHostname.MatchString(link.Hostname) || !validRef(link.DNS, "dns_event") ||
			!validRef(link.Connection, "connect_event") || gap <= 0 || gap > int64(t.WindowMS) {
			return false
		}
		current := link.Connection
		if cmp.Or(cmp.Compare(current.TimeMS, previous.TimeMS), cmp.Compare(current.Artifact, previous.Artifact), cmp.Compare(current.Line, previous.Line)) <= 0 {
			return false
		}
		key := struct {
			artifact string
			line     int
		}{current.Artifact, current.Line}
		if connections[key] {
			return false
		}
		connections[key] = true
		previous = current
	}
	return true
}

// ValidateIntrusionSummary checks worker accounting against the preserved input inventory.
func ValidateIntrusionSummary(response MVTResponse, expected map[string]string) error {
	s := response.Intrusion
	invalid := errors.New("incomplete or contradictory intrusion log coverage")
	if s == nil || (s.Schema != 1 && s.Schema != 2) || (s.Schema == 2) != (s.NetworkTimeline != nil) ||
		len(s.Files) != len(expected) || s.Events < 1 || s.Events > 10000 || s.Duplicates < 0 || s.TimestampSource != "SOURCE_UNIX_MS_NETWORK_NS_SECURITY_UTC" || len(s.UniqueEvents) > 64 {
		return invalid
	}
	seen, counts := map[string]bool{}, map[string]int{}
	total := 0
	for _, file := range s.Files {
		if seen[file.Path] || expected[file.Path] == "" || expected[file.Path] != file.Artifact || file.Lines < 0 || file.BlankLines < 0 || file.BlankLines > file.Lines || len(file.Events) > 64 {
			return invalid
		}
		seen[file.Path] = true
		parsed := strings.HasSuffix(strings.ToLower(file.Path), ".txt")
		if strings.HasSuffix(strings.ToLower(file.Path), ".zip") || parsed && file.Status != "PARSED" || !parsed && (file.Status != "UNPROCESSED" || file.Lines != 0 || len(file.Events) != 0) {
			return invalid
		}
		fileEvents := 0
		for kind, n := range file.Events {
			if len(kind) == 0 || len(kind) > 64 || n < 1 || n > 10000 {
				return invalid
			}
			counts[kind] += n
			fileEvents += n
		}
		if file.Lines-file.BlankLines > fileEvents {
			return invalid
		}
		total += fileEvents
	}
	unique := 0
	if len(counts) != len(s.UniqueEvents) {
		return invalid
	}
	for kind, n := range s.UniqueEvents {
		if n < 1 || n > counts[kind] {
			return invalid
		}
		unique += n
	}
	if total != s.Events || unique+s.Duplicates != total {
		return invalid
	}
	known := 0
	for _, kind := range []string{"dns_event", "connect_event", "security_event"} {
		n := s.UniqueEvents[kind]
		known += n
		var rows []json.RawMessage
		if raw, ok := response.Outputs[kind+".json"]; ok {
			if json.Unmarshal([]byte(raw), &rows) != nil || rows == nil {
				return invalid
			}
		}
		if len(rows) != n {
			return invalid
		}
	}
	if known == 0 {
		return invalid
	}
	if s.NetworkTimeline != nil && !validIntrusionTimeline(s.NetworkTimeline, s) {
		return errors.New("invalid intrusion log timeline references or coverage")
	}
	return nil
}
