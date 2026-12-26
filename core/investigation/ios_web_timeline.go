package investigation

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const iosWebTimelineCheck = "ios-safari-timeline"
const iosWebTimelineArtifact = "ios.safari.timeline.json"
const safariHistoryResult = "safari_history.json"
const safariStateResult = "safari_browser_state.json"
const safariWindow = 120 * time.Second
const safariLinkLimit = 512
const safariRowLimit = 10000

type iosWebTimeline struct {
	Schema           int                     `json:"schema"`
	WindowMS         int64                   `json:"window_ms"`
	History          safariOutputCoverage    `json:"history"`
	State            safariOutputCoverage    `json:"browser_state"`
	Matched          int                     `json:"matched"`
	Unmatched        int                     `json:"unmatched_state_records"`
	Unassessed       int                     `json:"unassessed_state_records"`
	Ambiguous        int                     `json:"ambiguous_state_records"`
	Omitted          int                     `json:"links_omitted"`
	VerifiedProfiles int                     `json:"verified_profiles,omitempty"`
	Sources          map[string]iosWebSource `json:"sources"`
	Links            []iosWebLink            `json:"links"`
}

type safariOutputCoverage struct {
	Status   string `json:"status"`
	Rows     int    `json:"rows"`
	Unusable int    `json:"unusable"`
}

type iosWebSource struct {
	ReceiptSHA256 string `json:"chunk_receipt_sha256,omitempty"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	Domain        string `json:"domain"`
	ManifestPath  string `json:"manifest_path"`
}

type iosWebLink struct {
	Hostname string         `json:"hostname"`
	URLHash  string         `json:"url_sha256"`
	History  iosWebEventRef `json:"history"`
	State    iosWebEventRef `json:"browser_state"`
}

type iosWebEventRef struct {
	Artifact string    `json:"artifact"`
	Row      int       `json:"mvt_output_row"`
	Time     time.Time `json:"reported_time_utc"`
	VisitID  string    `json:"visit_id,omitempty"`
}

type safariEventKey struct{ digest, domain, profile string }
type safariEvent struct {
	key      safariEventKey
	hostname string
	ref      iosWebEventRef
}

type iosBackupBlob struct {
	artifact string
	source   iosWebSource
}

type safariRecord struct {
	URL            string `json:"url"`
	HistoryPath    string `json:"safari_history_db"`
	VisitID        int64  `json:"visit_id"`
	HistoryTime    string `json:"isodate"`
	TabURL         string `json:"tab_url"`
	StatePath      string `json:"safari_browser_state_db"`
	LastViewedTime string `json:"last_viewed_timestamp"`
}

var safariDNSHost = regexp.MustCompile(`^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.?$`)

func recordIOSWebTimeline(r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, result modules.MVTResponse, comparison iosSafariComparison) error {
	timeline := buildIOSWebTimeline(imported, result, &comparison)
	data, err := json.Marshal(timeline)
	if err != nil {
		return err
	}
	if err := v.Put(iosWebTimelineArtifact, data); err != nil {
		return err
	}
	check := model.Check{ID: iosWebTimelineCheck, Status: "PARTIAL", Tool: "guard-ios-safari-timeline/2",
		Artifact: iosWebTimelineArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		Reason: fmt.Sprintf("Safari History %s, Browser State %s. %d profiles have both databases verified. %d candidate links, %d ambiguous, %d unmatched and %d unassessed tab records, %d unusable records, %d links beyond the storage limit. Matches use the same recorded URL and Safari profile within two minutes. Source clocks are unverified.",
			timeline.History.Status, timeline.State.Status, timeline.VerifiedProfiles, timeline.Matched, timeline.Ambiguous, timeline.Unmatched, timeline.Unassessed,
			timeline.History.Unusable+timeline.State.Unusable, timeline.Omitted)}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

func buildIOSWebTimeline(imported acquisition.Import, result modules.MVTResponse, comparison *iosSafariComparison) iosWebTimeline {
	evidence := safariBackupSources(imported, result.Backup)
	history, historyCoverage := readSafariEvents(result.Outputs, safariHistoryResult, "History.db", evidence)
	state, stateCoverage := readSafariEvents(result.Outputs, safariStateResult, "BrowserState.db", evidence)
	view := iosWebTimeline{Schema: 1, WindowMS: safariWindow.Milliseconds(), History: historyCoverage, State: stateCoverage,
		Sources: map[string]iosWebSource{}, Links: []iosWebLink{}}
	if comparison != nil {
		view.Schema = 2
		profiles := verifiedSafariProfiles(*comparison)
		view.VerifiedProfiles = len(profiles)
		history = slices.DeleteFunc(history, func(event safariEvent) bool {
			return !profiles[safariProfile{event.key.domain, event.key.profile}]
		})
		before := len(state)
		state = slices.DeleteFunc(state, func(event safariEvent) bool {
			return !profiles[safariProfile{event.key.domain, event.key.profile}]
		})
		view.Unassessed = before - len(state)
	}
	if historyCoverage.Status != "READ" {
		view.Unassessed += len(state)
		return view
	}
	historyByURL, stateByURL := groupSafariEvents(history), groupSafariEvents(state)
	for _, tab := range state {
		visits := nearbySafariEvents(historyByURL[tab.key], tab.ref.Time)
		if len(visits) == 0 {
			view.Unmatched++
			continue
		}
		if len(visits) != 1 || len(nearbySafariEvents(stateByURL[tab.key], visits[0].ref.Time)) != 1 {
			view.Ambiguous++
			continue
		}
		view.Matched++
		if len(view.Links) == safariLinkLimit {
			view.Omitted++
			continue
		}
		visit := visits[0]
		view.Links = append(view.Links, iosWebLink{Hostname: tab.hostname, URLHash: tab.key.digest, History: visit.ref, State: tab.ref})
	}
	sources := make(map[string]iosWebSource, len(evidence))
	for _, record := range evidence {
		sources[record.artifact] = record.source
	}
	for _, link := range view.Links {
		view.Sources[link.History.Artifact] = sources[link.History.Artifact]
		view.Sources[link.State.Artifact] = sources[link.State.Artifact]
	}
	return view
}

func iosBackupBlobs(imported acquisition.Import, backup *modules.IOSBackupSummary) map[string]iosBackupBlob {
	sources := map[string]iosBackupBlob{}
	if backup == nil || !backup.ManifestAssessed || !imported.Complete || imported.Format != acquisition.FormatIOSBackup {
		return sources
	}
	byArtifact := make(map[string]acquisition.ImportedFile, len(imported.Files))
	for _, item := range imported.Files {
		byArtifact[item.Artifact] = item
	}
	manifest := byArtifact[backup.ControlArtifacts["Manifest.db"]]
	if manifest.Status != "PRESERVED" || path.Base(manifest.Path) != "Manifest.db" {
		return sources
	}
	for _, row := range backup.ManifestRecords {
		if row.Status != "PRESENT" || len(row.FileID) != 40 || path.Clean(row.RelativePath) != row.RelativePath || row.Domain == "" {
			continue
		}
		source := byArtifact[row.Artifact]
		blobPath := row.FileID[:2] + "/" + row.FileID
		if source.Status != "PRESERVED" || source.Path != path.Join(path.Dir(manifest.Path), blobPath) || len(source.SHA256) != 64 {
			continue
		}
		sources[blobPath] = iosBackupBlob{artifact: row.Artifact, source: iosWebSource{Path: source.Path, SHA256: source.SHA256, ReceiptSHA256: source.ReceiptSHA256,
			Domain: row.Domain, ManifestPath: row.RelativePath}}
	}
	return sources
}

func isSafariBackupPath(relative string, name string) bool {
	profile := path.Dir(relative)
	return path.Base(relative) == name && (profile == "Library/Safari" || path.Dir(profile) == "Library/Safari/Profiles")
}

func safariBackupSources(imported acquisition.Import, backup *modules.IOSBackupSummary) map[string]iosBackupBlob {
	sources := iosBackupBlobs(imported, backup)
	for location, item := range sources {
		if !isSafariBackupPath(item.source.ManifestPath, "History.db") && !isSafariBackupPath(item.source.ManifestPath, "BrowserState.db") {
			delete(sources, location)
		}
	}
	return sources
}

func readSafariEvents(outputs map[string]string, name, sourceName string, sources map[string]iosBackupBlob) ([]safariEvent, safariOutputCoverage) {
	data, exists := outputs[name]
	if !exists {
		return nil, safariOutputCoverage{Status: "UNAVAILABLE"}
	}
	var rows []json.RawMessage
	if json.Unmarshal([]byte(data), &rows) != nil || rows == nil {
		return nil, safariOutputCoverage{Status: "INVALID"}
	}
	coverage := safariOutputCoverage{Status: "READ", Rows: len(rows)}
	if len(rows) > safariRowLimit {
		coverage.Status, coverage.Unusable = "LIMIT", len(rows)
		return nil, coverage
	}
	events := make([]safariEvent, 0, len(rows))
	for i, line := range rows {
		var row safariRecord
		if json.Unmarshal(line, &row) != nil {
			coverage.Unusable++
			continue
		}
		location, address, timestamp := row.StatePath, row.TabURL, row.LastViewedTime
		var visitID string
		if name == safariHistoryResult {
			location, address, timestamp = row.HistoryPath, row.URL, row.HistoryTime
			if row.VisitID <= 0 {
				coverage.Unusable++
				continue
			}
			visitID = strconv.FormatInt(row.VisitID, 10)
		}
		source, found := sources[location]
		stamp, err := time.Parse("2006-01-02 15:04:05.000000", timestamp)
		host := safariHTTPHost(address)
		if !found || path.Base(source.source.ManifestPath) != sourceName || host == "" || err != nil || stamp.Year() < 2001 || stamp.Year() >= 2100 {
			coverage.Unusable++
			continue
		}
		events = append(events, safariEvent{key: safariEventKey{fmt.Sprintf("%x", sha256.Sum256([]byte(address))), source.source.Domain, path.Dir(source.source.ManifestPath)},
			hostname: host, ref: iosWebEventRef{Artifact: source.artifact, Row: i + 1, Time: stamp, VisitID: visitID}})
	}
	slices.SortFunc(events, func(a, b safariEvent) int {
		return cmp.Or(a.ref.Time.Compare(b.ref.Time), cmp.Compare(a.ref.Row, b.ref.Row))
	})
	return events, coverage
}

func safariHTTPHost(address string) string {
	if len(address) > 4096 || strings.ContainsAny(address, " \t\r\n\\") {
		return ""
	}
	u, err := url.Parse(address)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := u.Hostname()
	if len(host) > 253 || !safariDNSHost.MatchString(host) {
		return ""
	}
	return strings.ToLower(host)
}

func groupSafariEvents(events []safariEvent) map[safariEventKey][]safariEvent {
	byURL := make(map[safariEventKey][]safariEvent)
	for _, event := range events {
		byURL[event.key] = append(byURL[event.key], event)
	}
	return byURL
}

func nearbySafariEvents(events []safariEvent, anchor time.Time) []safariEvent {
	start, end := anchor.Add(-safariWindow), anchor.Add(safariWindow)
	i, _ := slices.BinarySearchFunc(events, start, func(event safariEvent, at time.Time) int { return event.ref.Time.Compare(at) })
	j, _ := slices.BinarySearchFunc(events, end.Add(time.Nanosecond), func(event safariEvent, at time.Time) int { return event.ref.Time.Compare(at) })
	return events[i:j]
}
