package investigation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestResearchIndexes(t *testing.T) {
	sources, err := researchCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sources {
		for i := 0; i < s.Count; i++ {
			off := i * researchStride
			digest := hex.EncodeToString(s.data[off : off+32])
			if s.lookup(digest) == nil || s.lookup(digest[:63]) != nil {
				t.Fatal("invalid lookup", s.ID, i)
			}
		}
		if s.lookup(strings.Repeat("0", 64)) != nil || s.lookup(strings.Repeat("?", 64)) != nil {
			t.Fatal("invalid hash accepted")
		}
		now, _ := time.Parse(time.DateOnly, s.Checked)
		if s.status(now) != "COMPLETED" || s.status(now.AddDate(0, 0, 30)) != "PARTIAL" || s.status(now.Add(-time.Second)) != "PARTIAL" {
			t.Fatal("wrong freshness")
		}
		damaged := s
		damaged.data = append([]byte(nil), s.data...)
		damaged.data[0] ^= 1
		if damaged.validate() == nil {
			t.Fatal("damaged index accepted")
		}
		damaged.data[32], damaged.data[33] = 255, 255
		damaged.SHA256 = fmt.Sprintf("%x", sha256.Sum256(damaged.data))
		if damaged.validate() == nil {
			t.Fatal("invalid reference accepted")
		}
	}
}

func TestResearchReceiptsAndAttribution(t *testing.T) {
	v, err := vault.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var r model.Report
	if err = recordMobileFiles(&r, v, "ioc", nil); err != nil || len(r.Checks) != 0 {
		t.Fatal("empty scan")
	}
	sources, err := researchCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	for i, source := range sources {
		var report model.Report
		prefix := fmt.Sprintf("case%d.ioc", i)
		hash := hex.EncodeToString(source.data[:32])
		files := map[string]string{"control.apk": hash, "other.dex": strings.Repeat("0", 64)}
		if err = recordMobileFiles(&report, v, prefix, files); err != nil {
			t.Fatal(err)
		}
		if len(report.Checks) != 3 {
			t.Fatal("missing checks")
		}
		c := report.Checks[1+i]
		if c.HashCoverage == nil || c.HashCoverage.Matches != 1 || c.HashCoverage.Files != 2 || c.HashCoverage.Indicators != source.Count {
			t.Fatal("coverage", c)
		}
		raw, err := v.ReadVerified(c.Artifact)
		if err != nil || c.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatal("missing authenticated report")
		}
		found := 0
		for _, f := range report.Findings {
			if f.Assessment.Source == source.publisher() && f.Assessment.AnalysisArtifact == c.Artifact && f.Artifact == "control.apk" && f.Assessment.SourceVersion == source.Revision {
				found++
			}
		}
		if found != 1 {
			t.Fatal("source attribution")
		}
	}
}

func TestResearchMaintenanceStates(t *testing.T) {
	root := t.TempDir()
	receipt := map[string]any{"checked_at": "2026-12-18T00:00:00Z", "official_release_checks": map[string]any{
		"zimperium_rules": map[string]string{"status": "CHECKED", "latest": strings.Repeat("a", 40), "version_status": "REVIEW_REQUIRED"},
		"talos_rules":     map[string]string{"status": "SOURCE_UNAVAILABLE"}}}
	raw, _ := json.Marshal(receipt)
	if err := os.WriteFile(filepath.Join(root, "engine-maintenance-last.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	snap := readMaintenanceSnapshot(filepath.Join(root, "config.json"))
	if snap == nil || len(snap.Results) != 2 || snap.Results[0].ReleaseState != "REVIEW_REQUIRED" || snap.Results[1].Status != "SOURCE_UNAVAILABLE" {
		t.Fatalf("source status: %+v", snap)
	}
}

func TestVariableAPKInventories(t *testing.T) {
	for _, s := range []struct{ packages, reported, received int }{{300, 300, 300}, {305, 305, 305}, {305, 305, 300}, {300, 305, 305}} {
		var cap apkCapture
		var listing strings.Builder
		var inputs []map[string]any
		index := map[string]qfAPKReference{}
		for i := 0; i < s.packages; i++ {
			name := fmt.Sprintf("com.example.app%d", i)
			fmt.Fprintf(&listing, "package:%s\n", name)
			var files []map[string]string
			for j := i; j < s.reported; j += s.packages {
				artifact := fmt.Sprintf("apk.%04d.apk", j)
				digest := fmt.Sprintf("%x", sha256.Sum256([]byte(artifact)))
				files = append(files, map[string]string{"sha256": digest})
				if j < s.received {
					cap.Files = append(cap.Files, apkFile{Artifact: artifact, Package: name, SHA256: digest})
					index[digest] = qfAPKReference{Artifact: artifact, Occurrences: 1}
				}
			}
			inputs = append(inputs, map[string]any{"name": name, "files": files})
		}
		raw, _ := json.Marshal(inputs)
		parsed := parseQFPackages(raw, acquisition.ImportedFile{Artifact: "packages.json"}, index)
		plan, ok := planAPKReads("FIXTURE", listing.String())
		if !ok || len(plan) != s.packages || parsed == nil || len(parsed.Packages) != s.packages || parsed.FilesMatched != s.received || parsed.FilesUnmatched != s.reported-s.received || len(mvtAPKFiles(&cap)) != s.received || len(apkHashes(&cap)) != s.received {
			t.Fatalf("inventory %+v", s)
		}
	}
}
