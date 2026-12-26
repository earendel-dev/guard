package investigation

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

var errAPKSize = errors.New("APK exceeds 32 MiB")
var errAPKRecordLimit = errors.New("APK transport reached its record limit before confirming end of file")

const maxAPKFiles = modules.MVTAPKDigestEntries
const maxDEXFiles = 4096
const apkCaptureSchema = 2
const legacyAPKCaptureSchema = 1
const apkFinalizationReserve = 256 << 20
const nextAPKStorage = (33 << 20) + acquisition.MaxAPKDEXBytes

const apkFallbackCheckID = "apk-package-fallback"
const apkFallbackArtifact = "apk.package-fallback.txt"

type apkFile struct {
	Artifact        string           `json:"artifact"`
	SHA256          string           `json:"sha256"`
	Size            int              `json:"size"`
	Package         string           `json:"package"`
	Source          string           `json:"source,omitempty"`
	Parent          string           `json:"parent,omitempty"`
	Member          string           `json:"member,omitempty"`
	TransportSHA256 string           `json:"transport_sha256,omitempty"`
	Diagnostics     string           `json:"diagnostics,omitempty"`
	Large           *largeAPKPayload `json:"chunked_transport,omitempty"`
	DEXPartial      bool             `json:"dex_partial,omitempty"`
}

type largeAPKPayload struct {
	Chunks         []string `json:"chunks"`
	TransportBytes int64    `json:"bytes"`
	ReceiptSHA256  string   `json:"receipt_sha256"`
}

type apkCapture struct {
	Schema               int       `json:"schema"`
	Complete             bool      `json:"complete"`
	PreservationComplete *bool     `json:"preservation_complete,omitempty"`
	Files                []apkFile `json:"files"`
}

func (capture *apkCapture) preservedAllAPKs() bool {
	if capture == nil {
		return false
	}
	if capture.PreservationComplete != nil {
		return *capture.PreservationComplete
	}
	return capture.Complete
}

type apkReadPriority int

const (
	appDataAPK apkReadPriority = iota
	unknownAPKLocation
	systemAPK
)

type apkPackageRead struct {
	name     string
	priority apkReadPriority
	overlay  string
}

// planAPKReads also retains an unambiguous overlay claim for cross-checking
// against a separate single-path response before any bounded overlay read.
func planAPKReads(serial, listing string) ([]apkPackageRead, bool) {
	reported := map[string]apkReadPriority{}
	overlays := map[string]string{}
	complete := true
	for _, line := range strings.Split(listing, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := adbListedPackage(fields[0])
		if _, err := policy.PackagePathsArgs(serial, name); err != nil {
			complete = false
			continue
		}
		priority := unknownAPKLocation
		overlay := ""
		entry := strings.TrimPrefix(fields[0], "package:")
		if index := strings.LastIndexByte(entry, '='); index >= 0 {
			source := entry[:index]
			if _, err := policy.OverlayAPKArgs(serial, source, source); err == nil {
				priority, overlay = systemAPK, source
			} else if _, err := policy.APKArgs(serial, source); err == nil {
				priority = systemAPK
				if strings.HasPrefix(source, "/data/") {
					priority = appDataAPK
				}
			}
		}
		if prior, ok := reported[name]; ok && (prior != priority || overlays[name] != overlay) {
			priority, overlay = unknownAPKLocation, ""
		}
		overlays[name] = overlay
		reported[name] = priority
	}
	plan := make([]apkPackageRead, 0, len(reported))
	for name, priority := range reported {
		plan = append(plan, apkPackageRead{name, priority, overlays[name]})
	}
	slices.SortFunc(plan, func(a, b apkPackageRead) int {
		if order := cmp.Compare(a.priority, b.priority); order != 0 {
			return order
		}
		return cmp.Compare(a.name, b.name)
	})
	return plan, complete
}

func recordAPK(v *vault.Vault, r *model.Report, log *audit.Log, check model.Check, data []byte) error {
	if check.Artifact != "" {
		if err := v.Put(check.Artifact, data); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		check.ArtifactSHA256 = hex.EncodeToString(sum[:])
	}
	r.Checks = append(r.Checks, check)
	return log.Append("acquisition", check.ID, check.Status)
}

func (s *Service) collectAPKs(ctx context.Context, serial string, b *broker.Broker, v *vault.Vault, r *model.Report, log *audit.Log, packages string, checkpoint func()) (*apkCapture, error) {
	capture := &apkCapture{Schema: apkCaptureSchema, Complete: true, Files: []apkFile{}}
	plan, complete := planAPKReads(serial, packages)
	if len(plan) == 0 && ctx.Err() == nil {
		checkpoint()
		if ctx.Err() == nil {
			s.apkProgress(0, 0)
			started := time.Now().UTC()
			out := b.APKPackageInventory(ctx, serial)
			finished := time.Now().UTC()
			check := model.Check{ID: apkFallbackCheckID, Artifact: apkFallbackArtifact, Tool: "guard-apk/1", Started: &started, Finished: &finished}
			check.Status, check.Reason = classifyADBRead(out)
			if check.Status == "COMPLETED" {
				plan, complete = planAPKReads(serial, string(out.Output))
				if len(plan) == 0 || !complete {
					check.Status, check.Reason = "PARTIAL", "The alternate package list contained unrecognized or missing records."
				}
			}
			if err := recordAPK(v, r, log, check, out.Output); err != nil {
				return nil, err
			}
		}
	}
	packageCount := len(plan)
	capture.Complete = complete
	if len(plan) == 0 || len(plan) > 4096 {
		capture.Complete = false
		complete = false
		r.Checks = append(r.Checks, model.Check{ID: "apk-package-inventory", Status: "BLOCKED", Reason: "Missing or over-budget package inventory", Tool: "guard-apk/1"})
		plan = nil
	}
	locationCounts := map[apkReadPriority]int{}
	packageCoverage := make([]apkPackageCoverage, len(plan))
	capturedPackages := map[apkReadPriority]int{}
	skippedForStorage := 0
	skippedForCancellation := 0
	reportedPathsTotal := 0
	pathBytes, index, dexCount := 0, 0, 0
	var rawBytes int64
	for i, candidate := range plan {
		name := candidate.name
		locationCounts[candidate.priority]++
		if ctx.Err() == nil {
			checkpoint()
			s.apkProgress(i+1, len(plan))
		}
		check := model.Check{ID: fmt.Sprintf("apk-paths-%04d", i), Status: "NOT_RUN", Tool: "guard-apk/1"}
		coverage := &packageCoverage[i]
		*coverage = apkPackageCoverage{Package: name, PathCheck: check.ID, PathStatus: check.Status}
		if ctx.Err() != nil || pathBytes >= 16<<20 || index >= maxAPKFiles {
			switch {
			case ctx.Err() != nil:
				check.Reason = "Package path collection cancelled"
			case pathBytes >= 16<<20:
				check.Reason = "Package path interpretation budget reached"
			default:
				check.Reason = "APK file count limit reached before querying package paths"
			}
			capture.Complete = false
			if err := recordAPK(v, r, log, check, nil); err != nil {
				return nil, err
			}
			continue
		}
		started := time.Now().UTC()
		out := b.PackagePaths(ctx, serial, name)
		finished := time.Now().UTC()
		check.Started, check.Finished = &started, &finished
		check.Status, check.Reason = classifyADBRead(out)
		check.Artifact = fmt.Sprintf("apk.paths.%04d.txt", i)
		pathBytes += len(out.Output)
		if len(out.Output) > 64<<10 {
			check.Status, check.Reason = "PARTIAL", "Package path response exceeds the 64 KiB interpretation limit; original retained"
		}
		if err := recordAPK(v, r, log, check, out.Output); err != nil {
			return nil, err
		}
		coverage.PathStatus = check.Status
		if check.Status != "COMPLETED" {
			capture.Complete = false
			continue
		}
		paths := strings.Fields(strings.TrimSpace(string(out.Output)))
		reportedPaths := len(paths)
		coverage.ReportedPaths = &reportedPaths
		reportedPathsTotal += reportedPaths
		if len(paths) == 0 || len(paths) > 128 {
			coverage.PathStatus = "UNSUPPORTED"
			capture.Complete = false
			continue
		}
		seen := map[string]bool{}
		coverage.Reads = make(map[string]string, len(paths))
		capturedPackage := false
		for ordinal, token := range paths {
			if index >= maxAPKFiles {
				capture.Complete = false
				coverage.ReadLimit = len(paths) - ordinal
				break
			}
			index++
			check := model.Check{ID: fmt.Sprintf("apk-%04d", index), Status: "BLOCKED", Reason: "Untrusted APK source rejected", ReasonCode: "APK_PATH_REJECTED", Tool: "guard-apk/1"}
			source := strings.TrimPrefix(token, "package:")
			overlay := candidate.overlay != ""
			_, pathErr := policy.APKArgs(serial, source)
			if overlay {
				_, pathErr = policy.OverlayAPKArgs(serial, candidate.overlay, source)
			}
			if pathErr != nil || (overlay && len(paths) != 1) || !strings.HasPrefix(token, "package:") || seen[source] {
				coverage.Reads[check.ID] = check.Status
				capture.Complete = false
				if err := recordAPK(v, r, log, check, nil); err != nil {
					return nil, err
				}
				continue
			}
			seen[source] = true
			if ctx.Err() == nil {
				checkpoint()
			}
			if ctx.Err() != nil {
				check.Reason, check.ReasonCode = "APK acquisition cancelled", "APK_CANCELLED"
				skippedForCancellation++
			} else {
				check.Reason, check.ReasonCode = apkStorageSkipReason(v.Root)
				if check.Reason != "" {
					skippedForStorage++
				}
			}
			if check.Reason != "" {
				check.Status = "NOT_RUN"
				capture.Complete = false
				coverage.Reads[check.ID] = check.Status
				if err := recordAPK(v, r, log, check, nil); err != nil {
					return nil, err
				}
				continue
			}
			started := time.Now().UTC()
			var out process.Result
			if overlay {
				out = b.ReadOverlayAPK(ctx, serial, candidate.overlay, source)
			} else {
				out = b.ReadAPK(ctx, serial, source)
			}
			finished := time.Now().UTC()
			check.Started, check.Finished = &started, &finished
			check.Artifact = fmt.Sprintf("apk.%04d.apk", index)
			tailName := ""
			transport := out.Output
			payload, diagnostics, transportError := decodeDDStream(transport)
			transportSum := sha256.Sum256(transport)
			diagnosticName := ""
			if diagnostics != nil {
				out.Output = payload
				diagnosticName = fmt.Sprintf("apk.%04d.dd.txt", index)
				if err := v.Put(diagnosticName, diagnostics); err != nil {
					return nil, err
				}
			} else if len(out.Output) > 32<<20 {
				tailName = fmt.Sprintf("apk.%04d.transport-tail.bin", index)
				if err := v.Put(tailName, out.Output[32<<20:]); err != nil {
					return nil, err
				}
				out.Output = out.Output[:32<<20]
			}
			check.Artifact = fmt.Sprintf("apk.%04d.apk", index)
			check.Status, check.Reason = "COMPLETED", "Bounded package-code read; package and path are untrusted device claims"
			check.ReasonCode = "APK_CAPTURED"
			if out.Err != nil || len(out.Output) == 0 || transportError != nil || len(out.Stderr) > 0 {
				check.Status, check.Reason = "FAILED", "APK read failed or produced diagnostics; available bytes retained"
				check.ReasonCode = "APK_READ_FAILED"
			}
			if check.Status == "COMPLETED" && !bytes.HasPrefix(out.Output, []byte{'P', 'K', 3, 4}) {
				check.Status, check.Reason = "NOT_AVAILABLE", "Device returned a non-APK response; exact bytes preserved"
				check.ReasonCode = "APK_FORMAT_UNEXPECTED"
			}
			if errors.Is(transportError, errAPKSize) {
				check.Status, check.Reason = "PARTIAL", "APK exceeds the 32 MiB file bound; captured transport prefix and tail retained"
				check.ReasonCode = "APK_FILE_TOO_LARGE"
			}
			if errors.Is(transportError, errAPKRecordLimit) {
				check.Status, check.Reason = "PARTIAL", "APK transport reached its read limit before confirming end of file; retained bytes and read receipt preserved"
				check.ReasonCode = "APK_READ_TRUNCATED"
			}
			if out.Truncated {
				check.Status, check.Reason = "PARTIAL", "APK read or its diagnostics exceeded transport bounds; available bytes retained"
				check.ReasonCode = "APK_READ_TRUNCATED"
			}
			if len(out.Stderr) > 0 {
				if err := v.Put(fmt.Sprintf("apk.%04d.stderr.txt", index), out.Stderr); err != nil {
					return nil, err
				}
			}
			executionError := ""
			if out.Err != nil {
				executionError = out.Err.Error()
			}
			localDiagnostics := ""
			if len(out.Stderr) > 0 {
				localDiagnostics = fmt.Sprintf("apk.%04d.stderr.txt", index)
			}
			receipt, err := json.Marshal(map[string]any{"schema": 1, "transport_sha256": hex.EncodeToString(transportSum[:]), "transport_bytes": len(transport), "transport_truncated": out.Truncated || errors.Is(transportError, errAPKRecordLimit), "footer_separated": diagnosticName != "", "payload_or_prefix": check.Artifact, "footer": diagnosticName, "tail": tailName, "local_stderr": localDiagnostics, "execution_error": executionError})
			if err != nil {
				return nil, err
			}
			if err = v.Put(fmt.Sprintf("apk.%04d.transport.json", index), receipt); err != nil {
				return nil, err
			}
			rawBytes += int64(len(transport))
			coverage.Reads[check.ID] = check.Status
			if err := recordAPK(v, r, log, check, out.Output); err != nil {
				return nil, err
			}
			var original *apkFile
			if !overlay && errors.Is(transportError, errAPKSize) && out.Err == nil && len(out.Stderr) == 0 && !out.Truncated &&
				bytes.HasPrefix(out.Output, []byte{'P', 'K', 3, 4}) && ctx.Err() == nil {
				checkpoint()
				if ctx.Err() == nil {
					initialSize, initialLimited, err := findDDFooter(transport[max(0, len(transport)-1024):], int64(len(transport)), 513)
					if err != nil {
						return nil, err
					}
					s.progressTo("ACQUISITION_APK_LARGE")
					original, err = preserveLargeAPK(ctx, serial, source, name, b, v, r, log, transport[:initialSize], initialLimited, index)
					s.apkProgress(i+1, len(plan))
					if err != nil {
						return nil, err
					}
				}
			}
			if check.Status == "COMPLETED" {
				sum := sha256.Sum256(out.Output)
				original = &apkFile{Artifact: check.Artifact, SHA256: hex.EncodeToString(sum[:]), Size: len(out.Output), Package: name, Source: source, TransportSHA256: hex.EncodeToString(transportSum[:]), Diagnostics: diagnosticName}
			}
			if original == nil {
				capture.Complete = false
				continue
			}
			capture.Files = append(capture.Files, *original)
			capturedPackage = true
			dexBudget := acquisition.APKDEXBudget{Bytes: acquisition.MaxAPKDEXBytes, Members: maxDEXFiles - dexCount}
			coverageArtifactSHA := fmt.Sprintf("%x", sha256.Sum256(out.Output))
			var dex map[string][]byte
			var extractError error
			if original.Large != nil {
				reader := acquisition.NewSealedChunkReader(ctx, v, original.Large.Chunks, original.Large.TransportBytes)
				dex, extractError = dexBudget.ExtractAvailableReader(ctx, reader, int64(original.Size))
				reader.Close()
				delete(coverage.Reads, check.ID)
				coverage.Reads[fmt.Sprintf("apk-large-%04d", index)] = "COMPLETED"
				coverageArtifactSHA = original.Large.ReceiptSHA256
			} else {
				dex, extractError = dexBudget.ExtractAvailable(ctx, out.Output)
			}
			derived := model.Check{ID: fmt.Sprintf("apk-dex-%04d", index), Status: "COMPLETED", Reason: "Top-level DEX members verified against the preserved APK", Tool: "guard-apk-dex/1", Artifact: original.Artifact, ArtifactSHA256: coverageArtifactSHA}
			members := make([]string, 0, len(dex))
			for member := range dex {
				members = append(members, member)
			}
			sort.Strings(members)
			if extractError != nil {
				capture.Complete = false
				capture.Files[len(capture.Files)-1].DEXPartial = true
				derived.Status, derived.Reason = "PARTIAL", fmt.Sprintf("%d verified DEX members retained. %s", len(members), extractError)
			}
			for j, member := range members {
				data := dex[member]
				artifact := fmt.Sprintf("dex.%04d.%03d.dex", index, j)
				if err := v.Put(artifact, data); err != nil {
					return nil, err
				}
				sum := sha256.Sum256(data)
				capture.Files = append(capture.Files, apkFile{Artifact: artifact, SHA256: hex.EncodeToString(sum[:]), Size: len(data), Parent: original.Artifact, Member: member, Package: name})
			}
			dexCount += len(members)
			r.Checks = append(r.Checks, derived)
		}
		if capturedPackage {
			capturedPackages[candidate.priority]++
		}
	}
	if err := recordAPKPackageCoverage(v, r, log, packageCoverage, packageCount, complete); err != nil {
		return nil, err
	}
	preservedAll := complete && packageCount > 0 && len(packageCoverage) == packageCount &&
		!slices.ContainsFunc(packageCoverage, func(row apkPackageCoverage) bool { return row.Status != "COMPLETE" })
	capture.PreservationComplete = &preservedAll
	raw, err := json.Marshal(capture)
	if err != nil {
		return nil, err
	}
	if err = v.Put("apk.inventory.json", raw); err != nil {
		return nil, err
	}
	status := "COMPLETED"
	if !capture.preservedAllAPKs() {
		status = "PARTIAL"
	}
	r.Checks = append(r.Checks, model.Check{ID: "apk-acquisition", Status: status, Reason: fmt.Sprintf("%d of %d packages yielded at least one complete APK. By reported location: app data %d/%d, unknown %d/%d, system %d/%d. %d complete APKs and %d eligible DEX files. Completed package path queries reported %d path entries. APK transport received %d bytes. %d reads skipped for case storage and %d skipped after cancellation.",
		capturedPackages[appDataAPK]+capturedPackages[unknownAPKLocation]+capturedPackages[systemAPK], len(plan),
		capturedPackages[appDataAPK], locationCounts[appDataAPK], capturedPackages[unknownAPKLocation], locationCounts[unknownAPKLocation],
		capturedPackages[systemAPK], locationCounts[systemAPK], len(capture.Files)-dexCount, dexCount, reportedPathsTotal, rawBytes,
		skippedForStorage, skippedForCancellation), Artifact: "apk.inventory.json", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Tool: "guard-apk/1"})
	appendAPKDEXScope(r, capture, raw)
	return capture, nil
}

func appendAPKDEXScope(r *model.Report, capture *apkCapture, raw []byte) {
	if capture.PreservationComplete == nil {
		return
	}
	parents, partial, dex := 0, 0, 0
	for _, file := range capture.Files {
		if file.Parent != "" {
			dex++
			continue
		}
		parents++
		if file.DEXPartial {
			partial++
		}
	}
	if parents == 0 {
		return
	}
	status := "COMPLETED"
	if partial > 0 || !capture.preservedAllAPKs() {
		status = "PARTIAL"
	}
	r.Checks = append(r.Checks, model.Check{ID: "apk-dex-coverage", Status: status, Tool: "guard-apk-dex/1", Artifact: "apk.inventory.json",
		ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Reason: fmt.Sprintf("%d DEX files were derived from %d preserved APKs. DEX extraction had limits in %d APKs.", dex, parents, partial)})
}

func (s *Service) apkProgress(number, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tamperBlocked {
		s.progress = "ACQUISITION_APK"
		s.apkPackageNumber, s.apkPackageTotal = number, total
	}
}

func apkStorageSkipReason(root string) (reason, code string) {
	available, err := storage.AvailableBytes(root)
	if err != nil {
		return "Available case storage could not be verified for this read", "APK_STORAGE_UNVERIFIED"
	}
	if available < apkFinalizationReserve+nextAPKStorage {
		return "Insufficient free space for the next APK and safe case finalization", "APK_STORAGE_LOW"
	}
	return "", ""
}

func apkHashes(capture *apkCapture) map[string]string {
	hashes := map[string]string{}
	if capture != nil {
		for _, file := range capture.Files {
			hashes[file.Artifact] = file.SHA256
		}
	}
	return hashes
}

var ddRecords = regexp.MustCompile(`^([0-9]+)\+([0-9]+) records (in|out)$`)

// validDDCapture verifies record bounds and any reported exact byte count.
// Multiple partial records require dd's explicit total-byte accounting.
func validDDCapture(data, diagnostics []byte) bool {
	_, valid := ddCaptureAccounting(data, diagnostics)
	return valid
}

func ddCaptureAccounting(data, diagnostics []byte) (saturated bool, valid bool) {
	return ddAccounting(int64(len(data)), diagnostics, 513)
}

func ddAccounting(size int64, diagnostics []byte, recordLimit int64) (saturated bool, valid bool) {
	lines := strings.Split(strings.TrimSpace(string(diagnostics)), "\n")
	if len(lines) < 2 || len(lines) > 4 {
		return false, false
	}

	needsTotal := false
	for i, kind := range []string{"in", "out"} {
		match := ddRecords.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if match == nil || match[3] != kind {
			return false, false
		}
		full, fullError := strconv.ParseInt(match[1], 10, 64)
		partial, partialError := strconv.ParseInt(match[2], 10, 64)
		if fullError != nil || partialError != nil || full > size/65536 || partial > size-full*65536 ||
			recordLimit > 0 && full+partial > recordLimit {
			return false, false
		}
		remaining := size - full*65536
		if (remaining+65534)/65535 > partial {
			return false, false
		}
		saturated = saturated || recordLimit > 0 && full+partial == recordLimit
		needsTotal = needsTotal || partial > 1
	}
	hasTotal := false
	for _, line := range lines[2:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != strconv.FormatInt(size, 10) || fields[1] != "bytes" {
			return false, false
		}
		hasTotal = true
	}
	if needsTotal && !hasTotal {
		return false, false
	}

	return saturated, true
}

// decodeDDStream separates the raw exec transport footer using its exact byte
// count. Both the file and footer are retained so the original stream can be
// reconstructed and checked against its recorded digest. Windows shell output
// can translate binary newlines; exec-out avoids that conversion.
func decodeDDStream(stream []byte) ([]byte, []byte, error) {
	selected, recordLimit, err := findDDFooter(stream[max(0, len(stream)-1024):], int64(len(stream)), 513)
	if err != nil {
		return nil, nil, err
	}
	if selected > 32<<20 {
		return nil, nil, errAPKSize
	}
	if recordLimit {
		return stream[:selected], stream[selected:], errAPKRecordLimit
	}
	return stream[:selected], stream[selected:], nil
}

func findDDFooter(tail []byte, size, recordLimit int64) (int64, bool, error) {
	selected := int64(-1)
	limitReached := false
	for offset := range tail {
		if tail[offset] < '0' || tail[offset] > '9' {
			continue
		}
		footer := tail[offset:]
		position := size - int64(len(footer))
		saturated, valid := ddAccounting(position, footer, recordLimit)
		if !valid || len(strings.Split(strings.TrimSpace(string(footer)), "\n")) < 3 {
			continue
		}
		if selected >= 0 {
			return 0, false, errors.New("ambiguous dd transport footer")
		}
		selected = position
		limitReached = saturated
	}
	if selected < 0 {
		return 0, false, errors.New("missing or inconsistent dd transport accounting")
	}
	return selected, limitReached, nil
}

func mvtAPKFiles(capture *apkCapture) []modules.MVTAPKFile {
	files := []modules.MVTAPKFile{}
	if capture != nil {
		for _, file := range capture.Files {
			if file.Parent == "" {
				files = append(files, modules.MVTAPKFile{Package: file.Package, Artifact: file.Artifact, SHA256: file.SHA256})
			}
		}
	}
	return files
}
