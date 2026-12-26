package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

const intrusionTimelineCheck = "intrusion-network-timeline"
const intrusionTimelineArtifact = "intrusion.timeline.json"

type intrusionTimelineRecord struct {
	Schema     int                               `json:"schema"`
	SourceHash map[string]string                 `json:"original_sha256"`
	Timeline   *modules.IntrusionNetworkTimeline `json:"timeline"`
}

type IntrusionTimelineSource struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type IntrusionTimelineView struct {
	CaseID   string                             `json:"case_id"`
	SHA256   string                             `json:"sha256"`
	Sources  map[string]IntrusionTimelineSource `json:"sources"`
	Timeline *modules.IntrusionNetworkTimeline  `json:"timeline"`
}

// IntrusionTimeline reads the selected case only. The caller supplies an identity
// to prevent a pending read from being displayed in a different report.
func (s *Service) IntrusionTimeline(parent context.Context, caseID string) (*IntrusionTimelineView, error) {
	var view *IntrusionTimelineView
	err := s.inspectCaseArtifact(parent, caseID, "OPENING_INTRUSION_TIMELINE", intrusionTimelineCheck, intrusionTimelineArtifact, func(ctx context.Context, opened *vault.Vault, digest string) error {
		var err error
		view, err = readIntrusionTimeline(ctx, opened, digest)
		return err
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func (s *Service) inspectCaseArtifact(parent context.Context, caseID, progress, checkID, artifact string, read func(context.Context, *vault.Vault, string) error) error {
	ctx, done, err := s.sourceTask(parent, progress, false)
	if err != nil {
		return err
	}
	defer done()
	s.mu.Lock()
	root, key, signature, selected := s.casePath, s.savedKeyPath, s.savedSignature, s.latest
	keyRoot := s.config.KeyRoot
	s.mu.Unlock()
	if root == "" || selected == nil || caseID == "" || selected.CaseID != caseID {
		return errors.New("selected case is unavailable for evidence inspection")
	}
	selectedDigest, err := reportArtifactDigest(*selected, checkID, artifact)
	if err != nil {
		return err
	}
	if signature == "" {
		if keyRoot == "" || filepath.Base(root) != caseID || filepath.VolumeName(caseID) != "" {
			return errors.New("selected case key is unavailable")
		}
		key = filepath.Join(keyRoot, caseID+".key")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	opened, report, err := openAuthenticatedReport(ctx, root, key)
	if err != nil {
		return err
	}
	digest, err := reportArtifactDigest(report, checkID, artifact)
	if err != nil || report.CaseID != caseID || digest != selectedDigest || signature != "" && opened.ManifestSignature() != signature {
		return errors.New("selected report or evidence identity changed")
	}
	if err := read(ctx, opened, digest); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	currentID, currentSignature, err := vault.SignedCaseIdentity(opened.Root)
	if err != nil || currentID != caseID || currentSignature != opened.ManifestSignature() {
		return errors.New("case inventory changed while opening evidence")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.latest != selected || s.casePath != root || s.savedSignature != signature {
		return errors.New("case selection changed while opening evidence")
	}
	return nil
}

func reportArtifactDigest(report model.Report, checkID, artifact string) (string, error) {
	var digest string
	for _, check := range report.Checks {
		if check.ID != checkID {
			continue
		}
		statusAllowed := check.Status == "PARTIAL" || checkID == "apk-package-coverage" && check.Status == "COMPLETED" ||
			check.Scanner != nil && scannerFilesArtifact(check.ID, check.Artifact)
		if digest != "" || !statusAllowed || check.Artifact != artifact || len(check.ArtifactSHA256) != 64 {
			return "", errors.New("report has no usable signed evidence for this check")
		}
		digest = check.ArtifactSHA256
	}
	if digest == "" {
		return "", errors.New("report has no signed evidence for this check")
	}
	return digest, nil
}

func readIntrusionTimeline(ctx context.Context, opened *vault.Vault, digest string) (*IntrusionTimelineView, error) {
	entries := make(map[string]vault.Entry, len(opened.Entries))
	for _, entry := range opened.Entries {
		entries[entry.Name] = entry
	}
	entry, found := entries[intrusionTimelineArtifact]
	if !found || entry.SHA256 != digest || entry.Size > 1<<20 {
		return nil, errors.New("signed timeline artifact failed identity or size verification")
	}
	data, err := opened.ReadVerified(intrusionTimelineArtifact)
	if err != nil {
		return nil, err
	}
	var record intrusionTimelineRecord
	if json.Unmarshal(data, &record) != nil || record.Schema != 1 || record.Timeline == nil || record.SourceHash == nil {
		return nil, errors.New("invalid saved intrusion timeline")
	}
	data, err = opened.ReadVerified("intrusion.import.json")
	if err != nil {
		return nil, err
	}
	var capture acquisition.Import
	if json.Unmarshal(data, &capture) != nil || capture.Format != acquisition.FormatIntrusionLogs || !capture.Complete || len(capture.Files) > 4096 {
		return nil, errors.New("signed intrusion source inventory is unavailable")
	}
	inputs, originals := make(map[string]string, len(capture.Files)), make(map[string]IntrusionTimelineSource, len(capture.Files))
	for _, file := range capture.Files {
		if file.Status != "PRESERVED" || file.Path == "" || inputs[file.Path] != "" || originals[file.Artifact].Path != "" ||
			len(file.SHA256) != 64 || file.SHA256 != entries[file.Artifact].SHA256 {
			return nil, errors.New("contradictory signed intrusion source reference")
		}
		inputs[file.Path], originals[file.Artifact] = file.Artifact, IntrusionTimelineSource{Path: file.Path, SHA256: file.SHA256}
	}
	if entries["mvt.analysis.json"].Size > 8<<20 {
		return nil, errors.New("stored MVT analysis exceeds the preview budget")
	}
	data, err = opened.ReadVerified("mvt.analysis.json")
	if err != nil {
		return nil, err
	}
	var analysis modules.MVTResponse
	if json.Unmarshal(data, &analysis) != nil || analysis.Mode != "INTRUSION_LOGS_IMPORT" || analysis.Schema != 1 || !analysis.Executed ||
		!maps.Equal(analysis.Inputs, inputs) || modules.ValidateIntrusionSummary(analysis, inputs) != nil ||
		!reflect.DeepEqual(analysis.Intrusion.NetworkTimeline, record.Timeline) {
		return nil, errors.New("signed timeline and analysis coverage do not agree")
	}
	view := &IntrusionTimelineView{CaseID: opened.ID, SHA256: digest, Timeline: record.Timeline, Sources: make(map[string]IntrusionTimelineSource)}
	for _, link := range record.Timeline.Links {
		for _, ref := range []modules.IntrusionLogRef{link.DNS, link.Connection} {
			source := originals[ref.Artifact]
			if source.SHA256 == "" || source.SHA256 != record.SourceHash[ref.Artifact] {
				return nil, errors.New("timeline source digest does not match signed evidence")
			}
			view.Sources[ref.Artifact] = source
		}
	}
	if len(view.Sources) != len(record.SourceHash) {
		return nil, errors.New("timeline has unaccounted source references")
	}
	if err = verifyIntrusionTimelineLines(ctx, opened, record.Timeline); err != nil {
		return nil, err
	}
	return view, nil
}
