package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/earendel-dev/guard/core/buildinfo"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

const scanCheckpoint = "native.resume.json"

type scanPlanRecord struct {
	Source      string            `json:"source_case_id,omitempty"`
	Schema      int               `json:"schema"`
	Metadata    []string          `json:"metadata,omitempty"`
	Parent      string            `json:"parent,omitempty"`
	Previous    string            `json:"previous,omitempty"`
	Unfinalized bool              `json:"unfinalized,omitempty"`
	Digests     map[string]string `json:"input_sha256,omitempty"`
	Paths       map[string]string `json:"input_labels,omitempty"`
	// Only work still in scope. Results reside in separately sealed receipts.
	Targets map[string][]string `json:"targets,omitempty"`
}

func saveScanPlan(v *vault.Vault, p scanPlanRecord) error {
	p.Schema = 1
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	return v.Put(scanCheckpoint, b)
}

type scanSource struct {
	v          *vault.Vault
	entries    map[string]vault.Entry
	checkpoint scanPlanRecord
	token      string
	pending    bool
}

func loadScanSource(ctx context.Context, root, key string) (scanSource, error) {
	var src scanSource
	var err error
	if root == "" || key == "" {
		return src, errors.New("choose a case and its owner key")
	}
	if _, e := os.Lstat(filepath.Join(root, "manifest.json")); os.IsNotExist(e) {
		src.pending = true
		src.v, err = vault.OpenInterruptedScan(ctx, root, key)
	} else {
		var report model.Report
		src.v, report, err = openAuthenticatedReport(ctx, root, key)
		if err == nil {
			for _, c := range report.Checks {
				if c.ID == "runtime-file-integrity" && c.Status != "COMPLETED" {
					return src, errors.New("source runtime integrity requires review")
				}
				if c.Status == "COMPLETED" && c.Artifact == c.ID+".txt" {
					src.checkpoint.Metadata = append(src.checkpoint.Metadata, c.Artifact)
				}
			}
		}
	}
	if err != nil {
		return src, err
	}
	src.entries = map[string]vault.Entry{}
	for _, entry := range src.v.Entries {
		src.entries[entry.Name] = entry
	}
	if _, ok := src.entries[scanCheckpoint]; ok {
		raw, e := src.v.ReadVerified(scanCheckpoint)
		if e != nil {
			return src, e
		}
		src.checkpoint = scanPlanRecord{}
		if json.Unmarshal(raw, &src.checkpoint) != nil || src.checkpoint.Schema != 1 {
			return src, errors.New("invalid scan checkpoint")
		}
	}
	// Bind resumptions to the same exact original. A pending scan has no signed
	// manifest, so include its authenticated inventory in canonical name order.
	identity := src.v.ManifestSignature()
	if src.pending {
		names := make([]string, 0, len(src.entries))
		for n := range src.entries {
			names = append(names, n)
		}
		slices.Sort(names)
		h := sha256.New()
		for _, name := range names {
			fmt.Fprintf(h, "%s %s\n", name, src.entries[name].SealedSHA256)
		}
		identity = fmt.Sprintf("pending-%x", h.Sum(nil))
	}
	src.token = fmt.Sprintf("%x", sha256.Sum256([]byte(src.v.ID+"/"+identity)))
	return src, nil
}

var scanReceipt = regexp.MustCompile(`^native(\.large|\.retry)?\.(clamav|yara|yara-x)\.[0-9]{4}\.json$`)

type scanInput struct {
	file   apkFile
	digest string
}

func (src scanSource) inputs() (map[string]scanInput, error) {
	if src.checkpoint.Parent != "" {
		return nil, errors.New("pick the original Android case first")
	}
	inventory, e := readAPKCapture(src.v, "apk.inventory.json")
	if e != nil {
		return nil, e
	}
	files := map[string]scanInput{}
	for _, f := range inventory.Files {
		entry, found := src.entries[f.Artifact]
		_, dup := files[f.Artifact]
		if !found || dup || f.Size <= 0 || len(f.SHA256) != 64 || f.Large == nil && (f.Size != entry.Size || entry.SHA256 != f.SHA256) || f.Large != nil && (f.Parent != "" || f.Size <= 32<<20 || int64(f.Size) > vault.MaxChunkedCaseBytes || f.Large.ReceiptSHA256 != entry.SHA256) {
			return nil, errors.New("invalid saved APK or DEX input")
		}
		files[f.Artifact] = scanInput{f, f.SHA256}
	}
	for _, op := range append(policy.Operations(), policy.ExtendedOperations()...) {
		name := string(op) + ".txt"
		if !slices.Contains(src.checkpoint.Metadata, name) {
			continue
		}
		entry, ok := src.entries[name]
		if !ok {
			return nil, errors.New("missing metadata input")
		}
		if _, dup := files[name]; dup {
			return nil, errors.New("ambiguous file input")
		}
		files[name] = scanInput{apkFile{Artifact: name, SHA256: entry.SHA256, Size: entry.Size}, entry.SHA256}
	}
	return files, nil
}

// A terminal row is evidence of earlier coverage only, never a fresh scan.
// Missing, failed or limited rows automatically remain on the work list.
func (src scanSource) completed(ctx context.Context, files map[string]scanInput) (map[string]map[string]bool, error) {
	done := map[string]map[string]bool{}
	for _, entry := range src.v.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := scanReceipt.FindStringSubmatch(entry.Name)
		if m == nil || (m[1] == ".retry") != (src.checkpoint.Parent != "") {
			continue
		}
		raw, err := src.v.ReadVerified(entry.Name)
		if err != nil {
			return nil, err
		}
		var result engines.CapturedResult
		err = json.Unmarshal(raw, &result)
		clear(raw)
		if err != nil || result.Kind != m[2] || len(result.Artifacts) > 128 {
			return nil, errors.New("invalid saved engine receipt")
		}
		if done[result.Kind] == nil {
			done[result.Kind] = map[string]bool{}
		}
		for _, row := range result.Artifacts {
			if row.Status != "COMPLETED" || (result.Status != "COMPLETED" && result.Status != "PARTIAL") {
				continue
			}
			input, ok := files[row.Artifact]
			if !ok || (src.checkpoint.Parent != "" && (src.checkpoint.Digests[row.Artifact] != input.digest || !slices.Contains(src.checkpoint.Targets[result.Kind], row.Artifact))) || row.SHA256 != input.digest || done[result.Kind][row.Artifact] {
				return nil, errors.New("scanner receipt does not match a unique input")
			}
			done[result.Kind][row.Artifact] = true
		}
	}
	return done, nil
}

func (src scanSource) plans(ctx context.Context, files map[string]scanInput, names []string) ([]nativePlan, error) {
	mapping := map[string]string{}
	for name := range src.entries {
		mapping[name] = name
	}
	used := map[string]bool{}
	plans := make([]nativePlan, 0, len(names))
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		input, ok := files[name]
		if !ok {
			return nil, errors.New("invalid continuation input")
		}
		f := input.file
		plan := nativePlan{source: src.v, size: int64(f.Size), names: []string{name}, output: &nativeOutput{i, "native.retry", "retry-"}}
		if f.Large != nil {
			copyLarge := *f.Large
			f.Large = &copyLarge
			if err := replayLargeAPK(ctx, src.v, &f, src.entries[name], src.entries, mapping, used); err != nil {
				return nil, err
			}
			plan.file = &apkSignatureInput{name: name, size: int64(f.Size), hash: f.SHA256, large: f.Large}
			plan.names = nil
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

// ContinueNative creates a signed supplement. No device or original case
// writes. An optional earlier supplement is always selected by the owner.
func (s *Service) ContinueNative(parent context.Context, root, key, prior, priorKey string, clamOnly bool) (string, error) {
	if (prior == "") != (priorKey == "") {
		return "", errors.New("previous supplement and key must be selected together")
	}
	roots := []string{root}
	if prior != "" {
		roots = append(roots, prior)
	}
	return s.offlineSession(parent, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
		return runGuardedOffline(ctx, s.config, "OFFLINE_REANALYSIS", func(ctx context.Context) (*model.Report, string, error) {
			return s.continueScans(ctx, root, key, prior, priorKey, clamOnly)
		}, roots...)
	})
}

func (s *Service) continueScans(ctx context.Context, root, key, prior, priorKey string, clamOnly bool) (result *model.Report, path string, returnErr error) {
	src, err := loadScanSource(ctx, root, key)
	if err != nil {
		return nil, "", err
	}
	files, err := src.inputs()
	if err != nil {
		return nil, "", err
	}
	done, err := src.completed(ctx, files)
	if err != nil {
		return nil, "", err
	}
	plan := scanPlanRecord{Source: src.v.ID, Parent: src.token, Unfinalized: src.pending, Targets: map[string][]string{}}
	if prior != "" {
		prev, e := loadScanSource(ctx, prior, priorKey)
		if e != nil {
			return nil, "", e
		}
		if prev.checkpoint.Source != src.v.ID || prev.checkpoint.Parent != src.token || len(prev.checkpoint.Targets) == 0 {
			return nil, "", errors.New("previous supplement belongs to another source")
		}
		recent, e := prev.completed(ctx, files)
		if e != nil {
			return nil, "", e
		}
		plan.Previous = prev.token
		for kind, names := range prev.checkpoint.Targets {
			if done[kind] == nil {
				done[kind] = map[string]bool{}
			}
			outstanding := map[string]bool{}
			for _, n := range names {
				if input, ok := files[n]; !ok || outstanding[n] || prev.checkpoint.Digests[n] != input.digest {
					return nil, "", errors.New("invalid previous target list")
				}
				outstanding[n] = true
			}
			for n := range files {
				if !outstanding[n] || recent[kind][n] {
					done[kind][n] = true
				}
			}
		}
	}
	var selected []engines.CapturedConfig
	total := 0
	if s.config.PythonSandbox == nil {
		return nil, "", errors.New("native sandbox not configured")
	}
	for _, engine := range s.config.NativeEngines {
		k := engine.Kind
		if clamOnly && k != "clamav" {
			continue
		}
		if k != "clamav" && k != "yara" && k != "yara-x" || plan.Targets[k] != nil {
			return nil, "", errors.New("invalid or duplicate native engine")
		}
		names := []string{}
		for name := range files {
			if !done[k][name] {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		plan.Targets[k] = names
		if len(names) > 0 {
			selected = append(selected, engine)
			total += len(names)
		}
	}
	if len(plan.Targets) == 0 {
		return nil, "", errors.New("requested scanner unavailable")
	}
	if total == 0 {
		return nil, "", nil
	}
	// Carry forward unselected engines when alternating between retry modes.
	for kind, finished := range done {
		if _, selected := plan.Targets[kind]; selected {
			continue
		}
		remaining := []string{}
		for name := range files {
			if !finished[name] {
				remaining = append(remaining, name)
			}
		}
		slices.Sort(remaining)
		plan.Targets[kind] = remaining
	}
	plan.Digests = map[string]string{}
	plan.Paths = map[string]string{}
	for _, names := range plan.Targets {
		for _, name := range names {
			input := files[name]
			plan.Digests[name] = input.digest
			if input.file.Parent != "" && input.file.Member != "" {
				if parent, ok := files[input.file.Parent]; ok && parent.file.Source != "" {
					plan.Paths[name] = parent.file.Source + " / " + input.file.Member
				}
			} else if input.file.Source != "" {
				plan.Paths[name] = input.file.Source
			}
		}
	}
	v, e := vault.New(s.config.EvidenceRoot, s.config.KeyRoot)
	if e != nil {
		return nil, "", e
	}
	path = v.Root
	log, e := v.NewAuditLog()
	if e != nil {
		return nil, path, e
	}
	defer log.Close()
	logPath := filepath.Join(path, "audit.pending")
	defer func() { finalizeOfflineTamper(ctx, v, log, logPath, &result, &path, &returnErr) }()
	r := &model.Report{Schema: 1, Version: buildinfo.Version, CaseID: v.ID, Started: time.Now().UTC(), Host: map[string]any{"trust": "UNKNOWN"}, Device: map[string]string{}, Findings: []model.Finding{}, Checks: []model.Check{}, Limitations: []string{"Supplemental scans only. Review the original case for earlier observations. Earlier results are never replaced or counted as new checks."}}
	if scope := offlineScope(ctx); scope != nil {
		scope.report = r
	}
	defer func() { finalizeOfflineCancellation(ctx, v, r, log, logPath, &result, &path, &returnErr) }()
	if e = log.Append("offline-retry", src.v.ID, "STARTED"); e != nil {
		return nil, path, e
	}
	if e = saveScanPlan(v, plan); e != nil {
		return nil, path, e
	}
	status := "COMPLETED"
	reason := "Authenticated saved case. Only incomplete file checks are in scope."
	if src.pending {
		status = "PARTIAL"
		reason = "Unfinalized source. Only individual recovered records are authenticated. Original completeness is unknown."
	}
	r.Checks = append(r.Checks, model.Check{ID: "native-retry-source", Tool: "guard-vault", Status: status, Reason: reason, Artifact: scanCheckpoint, ArtifactSHA256: v.Entries[0].SHA256})
	ctx = process.WithClamAVRetry(ctx)
	s.mu.Lock()
	if !s.tamperBlocked {
		s.progress = "ANALYSIS_NATIVE_SCHEDULED"
		s.nativeOutcomes = map[string]EngineProgress{}
		for _, engine := range selected {
			s.nativeOutcomes[engine.Kind] = EngineProgress{}
		}
		s.nativeFileTotal = total
	}
	s.mu.Unlock()
	offset := 0
	for _, engine := range selected {
		names := plan.Targets[engine.Kind]
		plans, e := src.plans(ctx, files, names)
		if e != nil {
			return nil, path, e
		}
		cfg := s.config
		cfg.NativeEngines = []engines.CapturedConfig{engine}
		for i := range plans {
			plans[i].sealed = s.engineProgress
			plans[i].record = fmt.Sprintf("retry.%s.schedule.%04d.json", engine.Kind, i)
		}
		finished := 0
		batches, e := runNativeFileQueue(ctx, cfg, v, plans, s.nativeAdmissionProgress, func(n int) {
			s.mu.Lock()
			defer s.mu.Unlock()
			finished = n
			if !s.tamperBlocked {
				s.nativeFileCompleted = offset + n
			}
		})
		if e != nil {
			return nil, path, e
		}
		if e = recordRetry(ctx, v, r, log.Append, engine, names, files, batches); e != nil {
			return nil, path, e
		}
		if ctx.Err() != nil {
			return nil, path, ctx.Err()
		}
		offset += finished
	}
	if e = finalizeOffline(ctx, v, r, log, logPath); e != nil {
		return nil, path, e
	}
	return r, path, nil
}

func recordRetry(ctx context.Context, v *vault.Vault, r *model.Report, appendEvent func(string, string, string) error, engine engines.CapturedConfig, names []string, files map[string]scanInput, batches []nativeBatch) error {
	rows := make([]importedScan, len(names))
	counts := &model.ScannerCoverage{Eligible: len(names)}
	for i, name := range names {
		b := batches[i]
		row := b.missing(engine.Kind)
		row.Artifact = name
		row.ArtifactSHA256 = files[name].digest
		res, receipt, e := b.readResult(v, engine.Kind)
		if e != nil {
			return e
		}
		if receipt.name != "" {
			row.Result, row.ResultSHA256 = receipt.name, receipt.digest
			if len(res.Artifacts) == 1 {
				a := res.Artifacts[0]
				if a.Artifact != name || a.SHA256 != row.ArtifactSHA256 {
					return errors.New("retry file attribution mismatch")
				}
				row.recordOutcome(a, res.Reason, engine.Kind)
			} else if len(res.Artifacts) != 0 || res.Status == "COMPLETED" {
				return errors.New("missing or ambiguous file result")
			} else {
				row.Status, row.Reason = res.Status, res.Reason
			}
			for j := range res.Findings {
				res.Findings[j].Artifact = receipt.name
			}
			appendAssessedFindings(r, res.Findings, nativeAssessment(engine, row.Result))
		}
		rows[i] = row
		switch row.Status {
		case "COMPLETED":
			counts.Completed++
		case "PARTIAL":
			counts.Limited++
		default:
			counts.Unprocessed++
		}
	}
	raw, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	check := model.Check{ID: "retry-" + engine.Kind, Status: "PARTIAL", Tool: engine.Kind, Scanner: counts, Artifact: "retry." + engine.Kind + ".inventory.json", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Reason: "Only newly attempted file checks. Results exclude earlier completed checks."}
	if engine.Kind == "clamav" {
		check.ClamAVTiming = "RETRY"
		if process.LongClamAV(ctx) {
			check.ClamAVTiming = "EXTENDED"
		}
	}
	if counts.Completed == counts.Eligible {
		check.Status = "COMPLETED"
	}
	recordMemberChecks(&check, rows)
	if e = v.Put(check.Artifact, raw); e != nil {
		return e
	}
	r.Checks = append(r.Checks, check)
	return appendEvent("analysis", check.ID, check.Status)
}
