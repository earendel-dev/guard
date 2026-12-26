package investigation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

type apkSignatureInput struct {
	name, hash      string
	size            int64
	reportedPackage string
	large           *largeAPKPayload
}

type apkSignatureBatch struct {
	ArchiveSHA256 string                       `json:"archive_sha256,omitempty"`
	Rows          []modules.APKSignatureResult `json:"rows"`
	Diagnostics   string                       `json:"diagnostics,omitempty"`
}

// Failed groups are kept separately so final rows still bind each APK once.
type apkSignatureAttempt struct {
	ArchiveSHA256 string   `json:"archive_sha256"`
	Diagnostics   string   `json:"diagnostics"`
	Artifacts     []string `json:"artifacts"`
}

const maxSignatureSplits = 6

type apkSignatureRunner struct {
	run      func([]apkSignatureInput, int) (apkSignatureBatch, error)
	attempts []apkSignatureAttempt
	next     int
}

// Isolate a failed worker input without retrying invalid signatures or
// validation failures in the vault. Cap additional invocations per case.
func (r *apkSignatureRunner) verify(ctx context.Context, inputs []apkSignatureInput) ([]apkSignatureBatch, error) {
	if ctx.Err() != nil {
		return []apkSignatureBatch{{Rows: signatureRows(inputs, "NOT_RUN", "SESSION_BUDGET_OR_CANCELLATION")}}, nil
	}
	index := r.next
	r.next++
	batch, err := r.run(inputs, index)
	if err != nil {
		return nil, err
	}
	if len(inputs) < 2 || len(r.attempts) >= maxSignatureSplits || batch.Diagnostics == "" || ctx.Err() != nil ||
		len(batch.Rows) != len(inputs) || batch.Rows[0].Reason != "ISOLATED_VERIFIER_FAILED" {
		return []apkSignatureBatch{batch}, nil
	}
	attempt := apkSignatureAttempt{ArchiveSHA256: batch.ArchiveSHA256, Diagnostics: batch.Diagnostics}
	for _, input := range inputs {
		attempt.Artifacts = append(attempt.Artifacts, input.name)
	}
	r.attempts = append(r.attempts, attempt)
	mid := len(inputs) / 2
	left, err := r.verify(ctx, inputs[:mid])
	if err != nil {
		return nil, err
	}
	right, err := r.verify(ctx, inputs[mid:])
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

const apkSignatureArtifact = "apk.signatures.json"

type historicalJAR struct {
	API24  string               `json:"api24_status,omitempty"`
	API25  string               `json:"api25_status,omitempty"`
	Status string               `json:"status"`
	Leaves []process.LegacyLeaf `json:"verified_leaves,omitempty"`
}

type legacySignature struct {
	API30       string               `json:"api30_policy,omitempty"`
	API30Leaves []process.LegacyLeaf `json:"api30_verified_leaves,omitempty"`
	Historical  *historicalJAR       `json:"api23_only,omitempty"`
	Leaves      []process.LegacyLeaf `json:"verified_leaves,omitempty"`
	Artifact    string               `json:"artifact"`
	SHA256      string               `json:"sha256"`
	Status      string               `json:"status"`
}
type apkSignatureInventory struct {
	Legacy         []legacySignature            `json:"apksigner_v1_api26,omitempty"`
	LegacyRuntime  string                       `json:"apksigner_runtime_sha256,omitempty"`
	FailedAttempts []apkSignatureAttempt        `json:"failed_attempts,omitempty"`
	Schema         int                          `json:"schema"`
	Profile        string                       `json:"profile"`
	Crypto         string                       `json:"cryptography"`
	Config         modules.APKSignatureConfig   `json:"configuration"`
	PythonHash     string                       `json:"python_sha256"`
	Isolation      process.SandboxConfig        `json:"sandbox_pins"`
	Batches        []apkSignatureBatch          `json:"batches"`
	Skipped        []modules.APKSignatureResult `json:"skipped,omitempty"`
	Attribution    []apkManifestAttribution     `json:"manifest_attribution,omitempty"`
}

func compareLegacySigners(a, b []process.LegacyLeaf) string {
	if len(a) == 0 || len(b) == 0 {
		return "INCOMPLETE"
	}
	seen := map[string]bool{}
	for _, row := range a {
		if len(row.SHA256) != 64 || seen[row.SHA256] {
			return "INCOMPLETE"
		}
		seen[row.SHA256] = true
	}
	for _, row := range b {
		if len(row.SHA256) != 64 {
			return "INCOMPLETE"
		}
		if !seen[row.SHA256] {
			return "SIGNER_MISMATCH"
		}
		delete(seen, row.SHA256)
	}
	if len(seen) != 0 {
		return "SIGNER_MISMATCH"
	}
	return "SAME_SIGNERS"
}
func capturedAPKSignatureInputs(capture *apkCapture) []apkSignatureInput {
	var inputs []apkSignatureInput
	if capture != nil {
		for _, file := range capture.Files {
			if file.Parent == "" {
				inputs = append(inputs, apkSignatureInput{name: file.Artifact, hash: file.SHA256, size: int64(file.Size), reportedPackage: file.Package, large: file.Large})
			}
		}
	}
	return inputs
}

func importedAPKSignatureInputs(imported acquisition.Import) []apkSignatureInput {
	var inputs []apkSignatureInput
	for _, file := range imported.Files {
		if file.Status == "PRESERVED" && isImportedAPK(file.Path) {
			input := apkSignatureInput{name: file.Artifact, hash: file.SHA256, size: file.Size}
			if len(file.Chunks) > 0 {
				input.large = &largeAPKPayload{Chunks: file.Chunks, TransportBytes: file.Size, ReceiptSHA256: file.ReceiptSHA256}
			}
			inputs = append(inputs, input)
		}
	}
	return inputs
}

func analyzeAPKSignatures(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, id string, inputs []apkSignatureInput, complete bool) error {
	check := model.Check{ID: id, Status: "NOT_AVAILABLE", Reason: "No preserved complete APK bytes for signature verification", Tool: "guard-apk-signatures/1"}
	stamp := model.Check{ID: strings.TrimSuffix(id, "signatures") + "source-stamps", Tool: "guard-apk-source-stamp/1"}
	attribution := model.Check{ID: "apk-manifest-attribution", Tool: "guard-apk-manifest-attribution/1"}
	switch {
	case len(inputs) == 0:
	case c.APKSignatures == nil:
		check.Reason = "APK signature v2/v3.0/v3.1 verifier is not enrolled"
	case runtime.GOOS != "linux" || runtime.GOARCH != "amd64":
		check.Status, check.Reason = "BLOCKED", "APK signature verification requires the Linux amd64 sandbox"
	case c.PythonSandbox == nil || !c.APKSignatures.ReviewedScript():
		check.Status, check.Reason = "BLOCKED", "Pinned reviewed APK signature verifier and Linux isolation required"
	default:
		if err := checkpointOfflineIntegrity(ctx); err != nil {
			return err
		}
		var err error
		if check, err = recordAPKSignatureBatches(ctx, c, v, check, &stamp, &attribution, inputs, complete); err != nil {
			return err
		}
	}
	if stamp.Status == "" {
		stamp.Status, stamp.Reason = check.Status, check.Reason
	}
	r.Checks = append(r.Checks, check, stamp)
	if err := log.Append("analysis", id, check.Status); err != nil {
		return err
	}
	if attribution.Status != "" {
		r.Checks = append(r.Checks, attribution)
		if err := log.Append("analysis", attribution.ID, attribution.Status); err != nil {
			return err
		}
	}
	return log.Append("analysis", stamp.ID, stamp.Status)
}

func recordAPKSignatureBatches(ctx context.Context, c Config, v *vault.Vault, check model.Check, stamp, attribution *model.Check, inputs []apkSignatureInput, complete bool) (model.Check, error) {
	start := time.Now().UTC()
	batches := make([]apkSignatureBatch, 0)
	counts := map[string]int{}
	stampCounts := map[string]int{}
	sdkCounts := map[string]int{}
	stampRotations := 0
	v3Verified, lineageVerified, v31Verified, v31Incomplete, covered, manifests := 0, 0, 0, 0, 0, 0
	var skipped []modules.APKSignatureResult
	runner := apkSignatureRunner{run: func(group []apkSignatureInput, index int) (apkSignatureBatch, error) {
		return executeAPKSignatureBatch(ctx, c, v, group, index)
	}}
	missingBlocks, missingDeclared := 0, 0
	nougatRejected := 0
	largeSupported := c.APKSignatures.SupportsLargeAPK()
	wholeSupported := c.APKSignatures.SupportsWholeAPK()
	for offset := 0; offset < len(inputs); {
		if ctx.Err() != nil {
			skipped = append(skipped, signatureRows(inputs[offset:], "NOT_RUN", "SESSION_BUDGET_OR_CANCELLATION")...)
			counts["NOT_RUN"] += len(inputs) - offset
			break
		}
		if candidate := inputs[offset]; candidate.large != nil &&
			(!largeSupported || candidate.size > modules.MaxLargeAPKSignatureBytes && !wholeSupported) {
			skipped = append(skipped, signatureRows(inputs[offset:offset+1], "NOT_RUN", "WHOLE_APK_EXCEEDS_VERIFIER_PROFILE")...)
			counts["NOT_RUN"]++
			offset++
			continue
		}
		batchInputs, err := nextAPKSignatureBatch(inputs[offset:])
		if err != nil {
			return check, err
		}
		groups, err := runner.verify(ctx, batchInputs)
		if err != nil {
			return check, err
		}
		for _, batch := range groups {
			for _, row := range batch.Rows {
				if row.Status == "NOT_PRESENT" && row.Reason == "JAR_DECLARES_V2_BLOCK_MISSING" {
					missingDeclared++
				}
				if row.Status == "NOT_PRESENT" && row.V3 == nil && row.V31 == nil {
					missingBlocks++
				}
				counts[row.Status]++
				if row.SourceStamp != nil {
					stampCounts[row.SourceStamp.Status]++
					if len(row.SourceStamp.Lineage) > 1 {
						stampRotations++
					}
				}
				if row.Manifest != nil && row.Manifest.Status == "READ" {
					manifests++
					if row.Manifest.SDK != nil {
						sdkCounts[row.Manifest.SDK.Status]++
					}
				}
				v3OK := row.V3 != nil && row.V3.Status == "VERIFIED"
				rotationOK := row.V31Rotation != nil && row.V31Rotation.Status == "VERIFIED"
				if rotationOK {
					v31Verified++
				} else if row.V31 != nil || row.V3 != nil && row.V3.Reason == "ADVERTISED_V31_BLOCK_MISSING" {
					v31Incomplete++
				}
				if v3OK {
					v3Verified++
				}
				if rotationOK {
					lineageVerified++
				} else if v3OK {
					for _, signer := range row.V3.Signers {
						if len(signer.Lineage) > 1 {
							lineageVerified++
							break
						}
					}
				}
				hasVerifiedSignature := row.Status == "VERIFIED" || row.Status == "NOT_PRESENT" && v3OK
				if hasVerifiedSignature && (row.V31 == nil || rotationOK) && (row.V3 == nil || v3OK) {
					covered++
				}
			}
			batches = append(batches, batch)
		}
		offset += len(batchInputs)
	}
	var legacy []legacySignature
	legacyVerified, historicalVerified, matching30 := 0, 0, 0
	runtimeHash := ""
	if missingBlocks > 0 && c.APKSignerRoot != "" {
		runtimeHash = process.APKSignerManifestDigest()
		byName := map[string]apkSignatureInput{}
		for _, file := range inputs {
			byName[file.name] = file
		}
		for _, batch := range batches {
			for _, row := range batch.Rows {
				if row.Status != "NOT_PRESENT" || row.V3 != nil || row.V31 != nil {
					continue
				}
				file, ok := byName[row.Artifact]
				if !ok || file.hash != row.SHA256 {
					return check, errors.New("unbound legacy APK input")
				}
				record := legacySignature{Artifact: file.name, SHA256: file.hash, Status: "NOT_RUN"}
				if file.size > 0 && file.size <= 256<<20 && ctx.Err() == nil {
					var data bytes.Buffer
					if err := copyAPKSignatureSource(ctx, v, file, &data); err != nil {
						if ctx.Err() == nil {
							return check, err
						}
					} else {
						record.Status = process.APKV1Details(ctx, *c.PythonSandbox, c.APKSignerRoot, data.Bytes(), &record.Leaves)
						if record.Status == "VERIFIED_API_26" {
							record.API30 = process.APKV1API30(ctx, *c.PythonSandbox, c.APKSignerRoot, data.Bytes(), &record.API30Leaves)
							if record.API30 == "VERIFIED_API_30" {
								record.API30 = compareLegacySigners(record.Leaves, record.API30Leaves)
								if record.API30 == "SAME_SIGNERS" {
									matching30++
								}
							}
						}
						if record.Status == "NOT_VERIFIED" && row.Reason == "JAR_DECLARES_V2_BLOCK_MISSING" && ctx.Err() == nil {
							hist := &historicalJAR{}
							hist.Status = process.APKV1Historical(ctx, *c.PythonSandbox, c.APKSignerRoot, data.Bytes(), &hist.Leaves)
							record.Historical = hist
							if hist.Status == "VERIFIED_API_23" && len(hist.Leaves) > 0 {
								historicalVerified++
								hist.API24, hist.API25 = process.APKV1Nougat(ctx, *c.PythonSandbox, c.APKSignerRoot, data.Bytes())
								if hist.API24 == "NOT_VERIFIED" && hist.API25 == "NOT_VERIFIED" {
									nougatRejected++
								}
							}
						}
						clear(data.Bytes())
					}
				}
				if record.Status == "VERIFIED_API_26" {
					legacyVerified++
				}
				legacy = append(legacy, record)
			}
		}
	}
	finished := time.Now().UTC()
	check.Started, check.Finished = &start, &finished
	check.Status = "PARTIAL"
	if covered == len(inputs) && complete && missingDeclared == 0 {
		check.Status = "COMPLETED"
	}
	if counts["FAILED"] == len(inputs) {
		check.Status = "FAILED"
	} else if counts["NOT_RUN"] == len(inputs) {
		check.Status = "NOT_RUN"
	}
	check.Reason = fmt.Sprintf("%d preserved APKs; %d verified v2, %d verified v3.0, %d verified v3.1 rotations, %d v3.1 rotations incomplete or invalid, %d with verified key rotation. %d have incomplete signature coverage, including %d worker failures and %d skipped. Authenticated manifest roots read: %d. Uses-sdk declarations read in %d APKs, absent in %d, partially resolved in %d, invalid in %d and unassessed in %d. See per-APK results.",
		len(inputs), counts["VERIFIED"], v3Verified, v31Verified, v31Incomplete, lineageVerified, len(inputs)-covered, counts["FAILED"], counts["NOT_RUN"], manifests,
		sdkCounts["READ"], sdkCounts["NOT_PRESENT"], sdkCounts["PARTIAL"], sdkCounts["INVALID"],
		len(inputs)-sdkCounts["READ"]-sdkCounts["NOT_PRESENT"]-sdkCounts["PARTIAL"]-sdkCounts["INVALID"])
	if len(legacy) > 0 {
		check.Reason += fmt.Sprintf(" AOSP apksigner verified %d of %d JAR signatures under API 26 policy. Recorded available leaf digests for comparison. Publisher identity remains unassessed. See apksigner_v1_api26 in apk.signatures.json.", legacyVerified, len(legacy))
		if legacyVerified > 0 {
			check.JARPolicy = &[2]int{matching30, legacyVerified}
			check.Reason += fmt.Sprintf(" Under API 30 policy %d of %d API 26 results verified with the same signer set.", matching30, legacyVerified)
		}
	} else if missingBlocks > 0 {
		check.Reason += fmt.Sprintf(" %d APKs had no v2 or v3 signing block. V1 signatures were not assessed.", missingBlocks)
	}
	if missingDeclared > 0 {
		check.ReasonCode = "APK_V2_DECLARATION_MISMATCH"
		check.Reason += fmt.Sprintf(" %d APKs contain an unverified JAR declaration of a missing v2 signing block. Review the originals independently. This discrepancy alone does not establish tampering.", missingDeclared)
	}
	if historicalVerified > 0 {
		check.Reason += fmt.Sprintf(" %d additional APKs have verifiable JAR certificates under historical Android API 23 policy. API 26 verification still failed. The declared v2 block is missing.", historicalVerified)
		check.Reason += fmt.Sprintf(" Of these, %d also failed both API 24 and 25 verification. Other outcomes are recorded per APK.", nougatRejected)
		check.LegacyRejected = &nougatRejected
	}
	if len(runner.attempts) > 0 {
		check.Reason += fmt.Sprintf(" %d failed verifier groups were split for independent checks. Original diagnostics were retained.", len(runner.attempts))
	}
	attributions := compareAPKManifestAttribution(inputs, batches, attribution, complete)
	raw, err := json.Marshal(apkSignatureInventory{Legacy: legacy, LegacyRuntime: runtimeHash,
		Schema: 1, Profile: modules.APKSignatureProfile, Crypto: c.APKSignatures.RuntimeVersion(),
		Config: *c.APKSignatures, PythonHash: c.PythonSHA256, Isolation: *c.PythonSandbox,
		Batches: batches, Skipped: skipped, Attribution: attributions, FailedAttempts: runner.attempts,
	})
	if err != nil {
		return check, err
	}
	check.Artifact, check.ArtifactSHA256 = apkSignatureArtifact, fmt.Sprintf("%x", sha256.Sum256(raw))
	stamp.Artifact, stamp.ArtifactSHA256, stamp.Started, stamp.Finished = check.Artifact, check.ArtifactSHA256, &start, &finished
	if attribution.Status != "" {
		attribution.Artifact, attribution.ArtifactSHA256 = check.Artifact, check.ArtifactSHA256
		attribution.Started, attribution.Finished = &start, &finished
	}
	setSourceStampCoverage(stamp, check.Status, stampCounts, len(inputs), stampRotations, complete)
	return check, v.Put(check.Artifact, raw)
}

// nextAPKSignatureBatch bounds one isolated invocation. Later batches get
// their own CPU, wall-time and memory allowance.
func nextAPKSignatureBatch(inputs []apkSignatureInput) ([]apkSignatureInput, error) {
	var size int64
	for index, source := range inputs[:min(len(inputs), 64)] {
		if source.large != nil {
			if index > 0 {
				return inputs[:index], nil
			}
			if source.size <= 32<<20 {
				return nil, errors.New("invalid large APK size in signature input")
			}
			return inputs[:1], nil
		}
		if source.size < 0 || source.size > 32<<20 {
			return nil, errors.New("invalid APK size in preserved inventory")
		}
		if size+source.size > 64<<20 {
			return inputs[:index], nil
		}
		size += source.size
	}
	return inputs[:min(len(inputs), 64)], nil
}

type apkManifestAttribution struct {
	Artifact        string `json:"artifact"`
	SHA256          string `json:"sha256"`
	ReportedPackage string `json:"reported_package"`
	ManifestPackage string `json:"manifest_package,omitempty"`
	ManifestSHA256  string `json:"manifest_sha256,omitempty"`
	Status          string `json:"status"`
}

// Compare only package claims attached to the preserved bytes by the package
// path acquisition. Filenames in owner-supplied AndroidQF folders are not claims.
func compareAPKManifestAttribution(inputs []apkSignatureInput, batches []apkSignatureBatch, check *model.Check, complete bool) []apkManifestAttribution {
	results := map[string]modules.APKSignatureResult{}
	for _, batch := range batches {
		for _, result := range batch.Rows {
			results[result.Artifact] = result
		}
	}
	var rows []apkManifestAttribution
	agree, different := 0, 0
	for _, input := range inputs {
		if !policy.ValidPackageID(input.reportedPackage) {
			continue
		}
		row := apkManifestAttribution{Artifact: input.name, SHA256: input.hash,
			ReportedPackage: input.reportedPackage, Status: "UNASSESSED"}
		result := results[input.name]
		if result.SHA256 == input.hash && result.HasAuthenticatedManifest() {
			row.ManifestPackage, row.ManifestSHA256 = result.Manifest.Package, result.Manifest.SHA256
			if input.reportedPackage == row.ManifestPackage {
				row.Status = "AGREES"
				agree++
			} else {
				row.Status = "DIFFERS"
				different++
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	check.Status = "PARTIAL"
	if different > 0 {
		check.Status = "INCONCLUSIVE"
	} else if complete && agree == len(inputs) {
		check.Status = "COMPLETED"
	}
	check.Reason = fmt.Sprintf("The package named by Android and the signed APK manifest agreed for %d files, differed for %d, and could not be compared for %d. A discrepancy makes the association uncertain.", agree, different, len(rows)-agree-different)
	return rows
}

func setSourceStampCoverage(check *model.Check, signatureStatus string, counts map[string]int, total, rotations int, complete bool) {
	if len(counts) == 0 {
		check.Status, check.Reason = "NOT_AVAILABLE", "The enrolled APK verifier recorded no source stamp results"
		if signatureStatus == "FAILED" || signatureStatus == "NOT_RUN" {
			check.Status = signatureStatus
		}
		return
	}
	assessed := counts["VERIFIED"] + counts["NOT_PRESENT"]
	check.Status = "PARTIAL"
	if assessed == total && complete {
		check.Status = "COMPLETED"
	}
	if assessed+counts["PARTIAL"]+counts["INVALID"] == 0 {
		check.Status = "INCONCLUSIVE"
	}
	check.Reason = fmt.Sprintf("Source stamps matched all assessed APK schemes in %d APKs. %d stamp results have partial coverage, %d were invalid, "+
		"%d had no stamp and %d could not be assessed. %d APKs contained verified stamp key rotation. Attribution to a distributor requires independent evidence.",
		counts["VERIFIED"], counts["PARTIAL"], counts["INVALID"], counts["NOT_PRESENT"], total-assessed-counts["PARTIAL"]-counts["INVALID"], rotations)
}

func signatureRows(inputs []apkSignatureInput, status, reason string) []modules.APKSignatureResult {
	rows := make([]modules.APKSignatureResult, 0, len(inputs))
	for _, file := range inputs {
		rows = append(rows, modules.APKSignatureResult{Artifact: file.name, SHA256: file.hash, Status: status, Reason: reason})
	}
	return rows
}

func executeAPKSignatureBatch(ctx context.Context, c Config, v *vault.Vault, inputs []apkSignatureInput, index int) (batch apkSignatureBatch, err error) {
	hashes := make(map[string]string, len(inputs))
	whole := len(inputs) == 1 && inputs[0].size > modules.MaxLargeAPKSignatureBytes
	var archive *process.EvidenceArchive
	if whole {
		file := inputs[0]
		archive, err = openWholeAPK(ctx, v, file)
		hashes[file.name] = file.hash
	} else {
		archive, err = process.NewEvidenceArchive(ctx, func(writer io.Writer) error {
			tarWriter := tar.NewWriter(writer)
			for _, file := range inputs {
				if err := ctx.Err(); err != nil {
					return err
				}
				if hashes[file.name] != "" {
					return errors.New("signature input does not match the preserved APK inventory")
				}
				if err := tarWriter.WriteHeader(&tar.Header{Name: file.name, Mode: 0400, Size: file.size, Format: tar.FormatUSTAR}); err != nil {
					return err
				}
				if err := copyAPKSignatureSource(ctx, v, file, tarWriter); err != nil {
					return err
				}
				hashes[file.name] = file.hash
			}
			return tarWriter.Close()
		})
	}
	if err != nil {
		if errors.Is(err, process.ErrWholeAPKView) {
			batch.Rows = signatureRows(inputs, "NOT_RUN", "WHOLE_APK_FILE_VIEW_UNAVAILABLE")
			return batch, nil
		}
		if errors.Is(err, process.ErrWholeAPKMemory) {
			batch.Rows = signatureRows(inputs, "NOT_RUN", "WHOLE_APK_MEMORY_UNAVAILABLE")
			return batch, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			batch.Rows = signatureRows(inputs, "NOT_RUN", "SESSION_BUDGET_OR_CANCELLATION")
			return batch, nil
		}
		return batch, err
	}
	defer archive.Close()
	batch.ArchiveSHA256 = archive.SHA256()
	batch.Rows, err = modules.RunAPKSignatures(ctx, c.Python, c.PythonSHA256, *c.APKSignatures, c.PythonSandbox, hashes, archive)
	if err != nil {
		status, reason := "FAILED", "ISOLATED_VERIFIER_FAILED"
		if ctx.Err() != nil {
			status, reason = "NOT_RUN", "SESSION_BUDGET_OR_CANCELLATION"
		}
		batch.Rows = signatureRows(inputs, status, reason)
		batch.Diagnostics = fmt.Sprintf("apk.signatures.failure.%04d.json", index)
		return batch, preserveWorkerFailure(v, batch.Diagnostics, err)
	}
	return batch, nil
}

func openWholeAPK(ctx context.Context, v *vault.Vault, file apkSignatureInput) (*process.EvidenceArchive, error) {
	if file.large == nil {
		return nil, errors.New("whole APK is missing its encrypted original")
	}
	reader := acquisition.NewSealedChunkReader(ctx, v, file.large.Chunks, file.large.TransportBytes)
	archive, err := process.NewWholeAPKFile(ctx, file.size, file.hash, reader, reader.Close)
	if err == nil {
		hash := sha256.New()
		size, err := io.Copy(hash, io.NewSectionReader(archive, 0, file.size))
		if err != nil || size != file.size || fmt.Sprintf("%x", hash.Sum(nil)) != file.hash {
			archive.Close()
			return nil, errors.Join(err, errors.New("whole APK could not be authenticated against the preservation receipt"))
		}
		return archive, nil
	}
	reader.Close()
	if !errors.Is(err, process.ErrWholeAPKView) || file.size > process.MaxMemoryAPKBytes {
		return nil, err
	}
	return process.NewWholeAPKSnapshot(ctx, file.size, func(writer io.Writer) error {
		return copyAPKSignatureSource(ctx, v, file, writer)
	})
}

func copyAPKSignatureSource(ctx context.Context, v *vault.Vault, file apkSignatureInput, destination io.Writer) error {
	digest := sha256.New()
	w := io.MultiWriter(destination, digest)
	var size int64
	var err error
	if file.large != nil {
		reader := acquisition.NewSealedChunkReader(ctx, v, file.large.Chunks, file.large.TransportBytes)
		defer reader.Close()
		size, err = io.Copy(w, io.NewSectionReader(reader, 0, file.size))
	} else {
		data, readErr := v.ReadVerified(file.name)
		if readErr != nil {
			return readErr
		}
		n, writeErr := w.Write(data)
		size, err = int64(n), writeErr
	}
	if err != nil {
		return err
	}
	if size != file.size || fmt.Sprintf("%x", digest.Sum(nil)) != file.hash {
		return errors.New("signature input does not match the preserved APK inventory")
	}
	return nil
}
