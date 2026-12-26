package investigation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const mvtIntrusionSourcesArtifact = "mvt.intrusion.sources.json"

var mvtIntrusionKinds = [...]string{"dns_event", "connect_event", "security_event"}

type mvtIntrusionOriginal struct {
	Artifact string `json:"artifact"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Line     int    `json:"line"`
	Copies   int    `json:"identical_event_copies"`
}

type mvtIntrusionCitation struct {
	mvtFindingSource
	Copies int `json:"identical_event_copies"`
}

func reviewMVTIntrusionFindings(ctx context.Context, r *model.Report, v *vault.Vault, log *audit.Log, capture acquisition.Import, result modules.MVTResponse, resultSHA256 string) ([]model.Finding, map[string]mvtFindingSource, error) {
	// A new module may overwrite or add different fields before writing results.
	if !result.Executed || result.Mode != "INTRUSION_LOGS_IMPORT" ||
		(result.Version != mvtBaseVersion && result.Version != mvtNovemberVersion && result.Version != mvtNextVersion) {
		return result.Findings, nil, nil
	}
	originals, err := readMVTIntrusionOriginals(ctx, v, capture)
	if err != nil {
		return nil, nil, err
	}
	if originals.events == nil {
		return result.Findings, nil, nil
	}
	engine := make(map[string]mvtIntrusionOutput, len(mvtIntrusionKinds))
	for _, kind := range mvtIntrusionKinds {
		engine[kind] = indexMVTIntrusionRows(result.Outputs[kind+".json"], kind)
	}
	if result.Intrusion != nil {
		if err := recordMVTIntrusionCoverage(r, v, log, originals, engine, resultSHA256); err != nil {
			return nil, nil, err
		}
	}
	if originals.limitReached {
		return result.Findings, nil, nil
	}
	alerts := mappedMVTIntrusionAlerts(result)
	if len(alerts) == 0 {
		return result.Findings, nil, nil
	}
	var scopedAlerts []int
	alertOriginals := make(map[int]mvtIntrusionOriginal)
	refs := make(map[string]mvtFindingSource)
	for i, alert := range alerts {
		output, known := engine[alert.Module]
		if !known {
			continue
		}
		alertRow := i + 1
		digest, valid := mvtIntrusionEventDigest(alert.Event, alert.Module, true)
		scopedAlerts = append(scopedAlerts, alertRow)
		source, found := originals.events[alert.Module][digest]
		if !valid || !found {
			continue
		}
		alertOriginals[alertRow] = source
		if row := output.rows[digest]; row > 0 {
			refs[result.Findings[i].ID] = mvtFindingSource{Artifact: source.Artifact, SHA256: source.SHA256,
				Output: model.FindingOutputReference{SourcePath: source.Path, SourceLine: source.Line,
					ResultFile: alert.Module + ".json", ResultRow: row, AlertRow: alertRow}}
		}
	}
	findings, err := recordMVTDNSReview(r, v, log, result.Findings, alerts, alertOriginals, refs, resultSHA256)
	if err != nil {
		return nil, nil, err
	}
	if err := recordMVTIntrusionSources(r, v, log, findings, scopedAlerts, alertOriginals, refs, resultSHA256); err != nil {
		return nil, nil, err
	}
	return findings, refs, nil
}

func recordMVTIntrusionSources(r *model.Report, v *vault.Vault, log *audit.Log, findings []model.Finding, scopedAlerts []int, originals map[int]mvtIntrusionOriginal, refs map[string]mvtFindingSource, resultSHA256 string) error {
	// Finding IDs were checked against the alert order before reviewing them.
	retained := make(map[string]bool, len(findings))
	for _, finding := range findings {
		retained[finding.ID] = true
	}
	scoped := 0
	for _, alertRow := range scopedAlerts {
		if retained[fmt.Sprintf("mvt-%d", alertRow)] {
			scoped++
		}
	}
	if scoped == 0 {
		return nil
	}
	citations := make(map[string]mvtIntrusionCitation, len(refs))
	for id, ref := range refs {
		if retained[id] {
			citations[id] = mvtIntrusionCitation{mvtFindingSource: ref, Copies: originals[ref.Output.AlertRow].Copies}
		}
	}
	record := struct {
		Schema       int                             `json:"schema"`
		Source       string                          `json:"source"`
		SourceSHA256 string                          `json:"source_sha256"`
		Scoped       int                             `json:"scoped_observations"`
		Citations    map[string]mvtIntrusionCitation `json:"source_by_finding"`
	}{1, "mvt.analysis.json", resultSHA256, scoped, citations}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = v.Put(mvtIntrusionSourcesArtifact, raw); err != nil {
		return err
	}
	check := model.Check{ID: "mvt-intrusion-source-references", Status: "PARTIAL", Tool: "guard-intrusion-references/1",
		Artifact: mvtIntrusionSourcesArtifact, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Reason: fmt.Sprintf("%d of %d DNS, connection and security findings cite a verified original log line and a unique MVT result row. Remaining findings cite the saved log inventory.", len(citations), scoped)}
	r.Checks = append(r.Checks, check)
	return log.Append("analysis", check.ID, check.Status)
}

func mappedMVTIntrusionAlerts(result modules.MVTResponse) []mvtAlert {
	if !result.Executed || result.Mode != "INTRUSION_LOGS_IMPORT" || len(result.Findings) == 0 {
		return nil
	}
	var raw []json.RawMessage
	if json.Unmarshal([]byte(result.Outputs["alerts.json"]), &raw) != nil || len(raw) != len(result.Findings) {
		return nil
	}
	alerts := make([]mvtAlert, len(raw))
	for i, finding := range result.Findings {
		if json.Unmarshal(raw[i], &alerts[i]) != nil || finding.ID != fmt.Sprintf("mvt-%d", i+1) || finding.Artifact != "intrusion.import.json" ||
			finding.Detail != mvtFindingDetail(alerts[i].Message) {
			return nil
		}
		if !utf8.Valid(raw[i]) || !evidenceJSONUnambiguous(raw[i]) {
			// Preserve this finding while leaving independent rows eligible.
			alerts[i].Event = nil
		}
	}
	return alerts
}

type mvtIntrusionOriginals struct {
	events          map[string]map[[32]byte]mvtIntrusionOriginal
	unverified      map[string]int
	unreadableLines int
	limitReached    bool
}

func readMVTIntrusionOriginals(ctx context.Context, v *vault.Vault, capture acquisition.Import) (mvtIntrusionOriginals, error) {
	if !capture.Complete || capture.Format != acquisition.FormatIntrusionLogs {
		return mvtIntrusionOriginals{}, nil
	}
	originals := mvtIntrusionOriginals{events: make(map[string]map[[32]byte]mvtIntrusionOriginal), unverified: make(map[string]int)}
	for _, kind := range mvtIntrusionKinds {
		originals.events[kind] = make(map[[32]byte]mvtIntrusionOriginal)
	}
	eventCount := 0
	for _, file := range capture.Files {
		if err := ctx.Err(); err != nil {
			return mvtIntrusionOriginals{}, err
		}
		if file.Status != "PRESERVED" || !strings.EqualFold(path.Ext(file.Path), ".txt") {
			continue
		}
		contents, err := v.ReadVerified(file.Artifact)
		if err != nil {
			return mvtIntrusionOriginals{}, err
		}
		if int64(len(contents)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(contents)) != file.SHA256 {
			return mvtIntrusionOriginals{}, errors.New("intrusion source file disagrees with the preserved inventory")
		}
		for line := 1; len(contents) > 0; line++ {
			if err := ctx.Err(); err != nil {
				return mvtIntrusionOriginals{}, err
			}
			record, remaining := nextIntrusionSourceLine(contents)
			contents = remaining
			if len(bytes.TrimSpace(record)) == 0 {
				continue
			}
			var envelope map[string]json.RawMessage
			if len(record) > 512<<10 || !utf8.Valid(record) || json.Unmarshal(record, &envelope) != nil ||
				len(envelope) == 0 || !evidenceJSONUnambiguous(record) {
				originals.unreadableLines++
				continue
			}
			for kind, raw := range envelope {
				events, known := originals.events[kind]
				if !known {
					continue
				}
				eventCount++
				if eventCount > 10000 {
					originals.limitReached = true
					return originals, nil
				}
				digest, valid := mvtIntrusionEventDigest(raw, kind, false)
				if !valid {
					originals.unverified[kind]++
					continue
				}
				original := events[digest]
				if original.Copies == 0 || file.Path < original.Path {
					original.Artifact, original.Path, original.SHA256, original.Line = file.Artifact, file.Path, file.SHA256, line
				}
				original.Copies++
				events[digest] = original
			}
		}
	}
	return originals, nil
}

type mvtIntrusionOutput struct {
	rows       map[[32]byte]int
	reported   int
	invalid    int
	repeated   int
	invalidSet bool
}

func indexMVTIntrusionRows(raw, kind string) mvtIntrusionOutput {
	if raw == "" {
		return mvtIntrusionOutput{}
	}
	var results []json.RawMessage
	if json.Unmarshal([]byte(raw), &results) != nil || results == nil || len(results) > 10000 {
		return mvtIntrusionOutput{invalidSet: true}
	}
	output := mvtIntrusionOutput{rows: make(map[[32]byte]int, len(results)), reported: len(results)}
	for i, result := range results {
		digest, valid := mvtIntrusionEventDigest(result, kind, true)
		if !valid {
			output.invalid++
			continue
		}
		if _, repeated := output.rows[digest]; repeated {
			output.repeated++
			output.rows[digest] = 0
		} else {
			output.rows[digest] = i + 1
		}
	}
	return output
}

func nextIntrusionSourceLine(data []byte) ([]byte, []byte) {
	at := bytes.IndexAny(data, "\r\n")
	if at < 0 {
		return data, nil
	}
	end := at + 1
	if data[at] == '\r' && end < len(data) && data[end] == '\n' {
		end++
	}
	return data[:at], data[end:]
}

func mvtIntrusionEventDigest(raw json.RawMessage, kind string, fromMVT bool) ([32]byte, bool) {
	if len(raw) == 0 || !utf8.Valid(raw) || !evidenceJSONUnambiguous(raw) {
		return [32]byte{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var event map[string]any
	if decoder.Decode(&event) != nil {
		return [32]byte{}, false
	}
	if _, ok := event["event_time"].(json.Number); !ok {
		return [32]byte{}, false
	}
	// Upstream may add these keys to its output. An original containing any
	// of them is ambiguous because the engine could overwrite the value.
	generated := []string{"timestamp", "matched_indicator"}
	switch kind {
	case "dns_event":
		generated = append(generated, "matched_ips")
	case "connect_event":
		generated = append(generated, "matched_ip")
	}
	for _, name := range generated {
		if _, exists := event[name]; exists {
			if !fromMVT {
				return [32]byte{}, false
			}
			delete(event, name)
		}
	}
	canonical, err := json.Marshal(event)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(canonical), true
}
