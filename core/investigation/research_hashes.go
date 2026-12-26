package investigation

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

// Published as part of the signed Guard application. Nothing from the
// maintenance receipt or network is used as a matching instruction.
//
//go:embed research/sources.json research/talos.dat research/zimperium.dat
var researchData embed.FS

const researchStride = sha256.Size + 2

type researchFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Hashes int    `json:"hashes"`
}

type researchIndex struct {
	ID         string
	Repository string
	Revision   string
	Published  time.Time
	Checked    string
	SHA256     string
	Count      int
	Inputs     []researchFile
	data       []byte
}

func (s researchIndex) validate() error {
	checked, err := time.Parse(time.DateOnly, s.Checked)
	rev, revErr := hex.DecodeString(s.Revision)
	if err != nil || revErr != nil || len(rev) != 20 || s.Published.IsZero() || !s.Published.Before(checked.AddDate(0, 0, 1)) ||
		s.Count < 1 || s.Count > 300000 || len(s.data) != researchStride*s.Count || len(s.Inputs) == 0 || len(s.Inputs) > 512 ||
		fmt.Sprintf("%x", sha256.Sum256(s.data)) != s.SHA256 {
		return errors.New("research catalog metadata or digest mismatch")
	}
	for _, input := range s.Inputs {
		hash, err := hex.DecodeString(input.SHA256)
		if err != nil || len(hash) != 32 || !validResearchPath(input.Path) || input.Hashes < 0 {
			return errors.New("invalid research file provenance")
		}
	}
	for i := 0; i < len(s.data); i += researchStride {
		idx := int(binary.BigEndian.Uint16(s.data[i+32:]))
		if idx >= len(s.Inputs) || s.Inputs[idx].Hashes == 0 || (i > 0 && bytes.Compare(s.data[i-researchStride:i-2], s.data[i:i+32]) >= 0) {
			return errors.New("invalid research index")
		}
	}
	return nil
}

func validResearchPath(path string) bool {
	if len(path) == 0 || len(path) > 200 || strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return false
	}
	for _, ch := range path {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune(" ,_./-", ch)) {
			return false
		}
	}
	return true
}

var researchCatalogs = sync.OnceValues(func() ([]researchIndex, error) {
	raw, err := researchData.ReadFile("research/sources.json")
	var sources []researchIndex
	if err != nil || json.Unmarshal(raw, &sources) != nil || len(sources) != 2 ||
		sources[0].ID != "zimperium" || sources[0].Repository != "Zimperium/IOC" ||
		sources[1].ID != "talos" || sources[1].Repository != "Cisco-Talos/IOCs" {
		return nil, errors.New("unexpected research sources")
	}
	for i := range sources {
		s := &sources[i]
		s.data, err = researchData.ReadFile("research/" + s.ID + ".dat")
		if err != nil {
			return nil, err
		}
		if err = s.validate(); err != nil {
			return nil, err
		}
	}
	return sources, nil
})

func (s researchIndex) lookup(hash string) *researchFile {
	if len(hash) != 64 {
		return nil
	}
	digest, err := hex.DecodeString(hash)
	if err != nil {
		return nil
	}
	pos := sort.Search(s.Count, func(i int) bool {
		off := i * researchStride
		return bytes.Compare(s.data[off:off+32], digest) >= 0
	}) * researchStride
	if pos == len(s.data) || !bytes.Equal(s.data[pos:pos+32], digest) {
		return nil
	}
	return &s.Inputs[binary.BigEndian.Uint16(s.data[pos+32:])]
}

func (s researchIndex) publisher() string {
	if s.ID == "talos" {
		return "Cisco Talos"
	}
	return "Zimperium zLabs"
}

func (s researchIndex) status(now time.Time) string {
	checked, _ := time.Parse(time.DateOnly, s.Checked)
	if now.Before(checked) || !now.Before(checked.AddDate(0, 0, 30)) {
		return "PARTIAL"
	}
	return "COMPLETED"
}

func recordResearchFiles(r *model.Report, v *vault.Vault, prefix string, files map[string]string) error {
	catalogs, err := researchCatalogs()
	if err != nil {
		r.Checks = append(r.Checks, model.Check{ID: prefix + "-research-hashes", Status: "BLOCKED", Reason: "Bundled research index verification failed", Tool: "guard-research-hashes/1"})
		return nil
	}
	now := time.Now().UTC()
	for _, s := range catalogs {
		id := prefix + "-" + s.ID + "-hashes"
		path := id + ".json"
		const tool = "guard-research-hashes/1"
		var matches []model.Finding
		for name, hash := range files {
			source := s.lookup(hash)
			if source == nil {
				continue
			}
			link := (&url.URL{Scheme: "https", Host: "github.com", Path: "/" + s.Repository + "/blob/" + s.Revision + "/" + source.Path}).String()
			matches = append(matches, model.Finding{
				ID: fmt.Sprintf("%s-%x", s.ID, sha256.Sum256([]byte(id+"|"+name+"|"+hash)))[:32], Severity: "REVIEW",
				Title: "File matches a published " + s.publisher() + " indicator", Artifact: name,
				Detail: fmt.Sprintf("SHA-256 %s appears in %s (source file SHA-256 %s). Verify the file and its context. This by itself does not establish installation, execution or monitoring.", hash, link, source.SHA256)})
		}
		sort.Slice(matches, func(i, j int) bool { return matches[i].Artifact < matches[j].Artifact })
		counts := &model.HashCoverage{Files: len(files), Indicators: s.Count, Matches: len(matches), Revision: s.Revision, Checked: s.Checked}
		status := s.status(now)
		raw, err := json.Marshal(map[string]any{"schema": 1, "publisher": s.publisher(), "repository": s.Repository, "snapshot": counts,
			"published": s.Published, "index_sha256": s.SHA256, "verified_at": now, "status": status, "matches": matches})
		if err != nil {
			return err
		}
		if err = v.Put(path, raw); err != nil {
			return err
		}
		reason := fmt.Sprintf("%s compared %d supplied file digests against %d exact SHA-256 indicators. %d matches. Snapshot checked %s. Only supplied files are covered.", s.publisher(), len(files), s.Count, len(matches), s.Checked)
		if status == "PARTIAL" {
			reason += " Snapshot requires a fresh source review."
		}
		r.Checks = append(r.Checks, model.Check{ID: id, Status: status, Reason: reason, Tool: tool, Artifact: path, ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), HashCoverage: counts})
		appendAssessedFindings(r, matches, model.FindingAssessment{Tool: tool, Source: s.publisher(), SourceVersion: s.Revision, AnalysisArtifact: path, Classification: model.ConfirmedIndicatorMatch, Match: "EXACT", ConfidenceRationale: "A complete SHA-256 matches a published research indicator.", FalsePositive: "An indicator can refer to a file stored for a legitimate purpose. Multiple publications may refer to the same incident."})
	}
	return nil
}
