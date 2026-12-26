package process

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

const NativeBatchBytes = 128 << 20
const NativeLargeAPKBytes = 128 << 20

// ClamAV cannot scan an individual file or member reaching 2 GiB.
const ClamAVMaxFileBytes = (2 << 30) - 1
const ClamAVArchiveMembers = 10_000
const clamAVLargeArchiveMembers = 131_072

// Single-input retry only. Leave the batch profile and scratch cap unchanged.
const ClamAVExpandedFileBytes = 256 << 20
const ClamAVExpandedScanBytes = 768 << 20

// ClamAVArchiveMemberLimit admits larger archive inventories for files that
// already use the dedicated whole-file scanner profile.
func ClamAVArchiveMemberLimit(largeArchive bool) int {
	if largeArchive {
		return clamAVLargeArchiveMembers
	}
	return ClamAVArchiveMembers
}

const clamAVFileScanSeconds = 120

var ErrNativeScannerStalled = errors.New("native scanner stopped reporting file results")

// ClamAVProfile uses the vendor archive allowances for ordinary inputs and
// expands them for complete large APKs regardless of their host transport.
func ClamAVProfile(size int64, largeAPK bool) (fileBytes, scanBytes int64, scratchMiB int) {
	if !largeAPK {
		return 100 << 20, 400 << 20, 512
	}
	size = min(size, ClamAVMaxFileBytes)
	return ClamAVMaxFileBytes, max(512<<20, 4*size), min(2048, max(512, 2*int((size+(1<<20)-1)>>20)))
}

// NativeRules describes one immutable database file; formats never come from evidence.
type NativeRules struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Format string `json:"format"`
}

// ReviewedMobileHashes accepts only the exact data-only derivatives of the
// December 2026 STIX review. The sandbox independently seals the pinned bytes.
func ReviewedMobileHashes(rule NativeRules) bool {
	if rule.Format != "hsb" || !filepath.IsAbs(rule.Path) {
		return false
	}
	if manifest, err := MobileManifest(filepath.Dir(rule.Path)); err == nil {
		return len(rule.SHA256) == 64 && manifest.Files[filepath.Base(rule.Path)] == rule.SHA256
	}
	switch filepath.Base(rule.Path) {
	case "mobile-amnesty.hsb":
		return rule.SHA256 == "a6ce637d662f6180306d1f8661ae48ca1efee9cec81863cca8aa56fb6246075f"
	case "mobile-echap.hsb":
		return rule.SHA256 == "b62edb8681924f6a16eb055685bb788e96b000111e291b13825c08215c70251e"
	case "mobile-mvt.hsb":
		return rule.SHA256 == "895c72a0f9b297ac20b54106669030f91865990d72d77551c566a00b03c926cb"
	}
	return false
}

// MobileHashSet permits vendor-only configurations and rejects partial,
// duplicated or unreviewed hash supplements.
func MobileHashSet(rules []NativeRules) ([]NativeRules, error) {
	var hashes []NativeRules
	seen := map[string]bool{}
	for _, r := range rules {
		if r.Format != "hsb" {
			continue
		}
		if !ReviewedMobileHashes(r) || seen[r.SHA256] || len(hashes) > 0 && filepath.Dir(hashes[0].Path) != filepath.Dir(r.Path) {
			return nil, errors.New("invalid mobile hash database")
		}
		seen[r.SHA256] = true
		hashes = append(hashes, r)
	}
	if len(hashes) != 0 && len(hashes) != 3 {
		return nil, errors.New("incomplete mobile hash databases")
	}
	return hashes, nil
}

func ClamAVBytecodeDatabase(rule NativeRules) bool {
	return (rule.Format == "cvd" || rule.Format == "cld") && filepath.Base(rule.Path) == "bytecode."+rule.Format
}

// WithLongClamAV selects the extended allowance for one investigation. It does not affect other
// callers, scanner updates, sandbox isolation or the parent's cancellation.
type longClamAVKey struct{}

type retryClamAVKey struct{}

// WithClamAVRetry selects the bounded single-file recovery pass only.
// It never alters the ordinary scan or enables additional engine features.
func WithClamAVRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, retryClamAVKey{}, true)
}
func ClamAVRetry(ctx context.Context) bool { b, _ := ctx.Value(retryClamAVKey{}).(bool); return b }

// Keep the same scratch allocation and file count caps. Reserve more
// cumulative decompression work for a single archive.
func ClamAVRetryProfile(size int64, large bool) (int64, int64) {
	if !large {
		return ClamAVExpandedFileBytes, ClamAVExpandedScanBytes
	}
	file, scan, _ := ClamAVProfile(size, true)
	return file, max(scan, 1<<30, 6*min(size, ClamAVMaxFileBytes))
}

func WithLongClamAV(ctx context.Context) context.Context {
	return context.WithValue(ctx, longClamAVKey{}, true)
}

func LongClamAV(ctx context.Context) bool {
	enabled, _ := ctx.Value(longClamAVKey{}).(bool)
	return enabled
}

// NativeRequest exposes captured bytes and pinned rules files, never an evidence directory.
type NativeRequest struct {
	longClamAV          bool
	retryClamAV         bool
	Kind                string
	ExecutableSHA256    string
	ClamAVRuntime       string
	YaraExecutable      string
	RulesPath           string
	RulesSHA256         string
	RulesFormat         string
	AdditionalRules     []NativeRules
	Artifacts           map[string][]byte
	LargeAPK            bool
	ClamAVExpandArchive bool
	APKSnapshot         *EvidenceArchive
	APKName             string
}

// RunNativeSandbox executes only approved file scanners against read-only anonymous snapshots.
// YARA's single-file profile avoids granting process/thread creation to a rule engine.
func RunNativeSandbox(ctx context.Context, profile SandboxConfig, request NativeRequest) Result {
	request.longClamAV = request.Kind == "clamav" && LongClamAV(ctx)
	request.retryClamAV = request.Kind == "clamav" && ClamAVRetry(ctx) && (request.APKSnapshot != nil || len(request.Artifacts) == 1)
	if err := ctx.Err(); err != nil {
		return Result{Err: err}
	}
	if request.Kind != "yara" && request.Kind != "clamav" {
		return Result{Err: errors.New("native scanner profile not approved")}
	}
	if len(request.AdditionalRules) > 7 || request.Kind != "clamav" && len(request.AdditionalRules) > 0 {
		return Result{Err: errors.New("additional databases are limited to seven ClamAV files")}
	}
	if request.ClamAVExpandArchive && (request.Kind != "clamav" || request.LargeAPK || request.APKSnapshot != nil || len(request.Artifacts) != 1) {
		return Result{Err: errors.New("expanded ClamAV archive scan requires one regular input")}
	}
	if request.APKSnapshot != nil {
		if !request.LargeAPK || !request.APKSnapshot.WholeAPK() || request.APKSnapshot.Size() <= NativeLargeAPKBytes ||
			len(request.Artifacts) > 0 || request.Kind == "clamav" && request.APKSnapshot.Size() > ClamAVMaxFileBytes {
			return Result{Err: errors.New("invalid whole APK scanner input")}
		}
		return runNativeSandbox(ctx, profile, request)
	}
	if len(request.Artifacts) == 0 || len(request.Artifacts) > 128 || request.Kind == "yara" && len(request.Artifacts) != 1 {
		return Result{Err: errors.New("invalid native artifact batch")}
	}
	maxFile := 32 << 20
	if request.LargeAPK {
		if len(request.Artifacts) != 1 {
			return Result{Err: errors.New("large APK scanning requires a single input")}
		}
		maxFile = NativeLargeAPKBytes
	}
	total := 0
	for _, data := range request.Artifacts {
		if len(data) > maxFile || request.LargeAPK && len(data) <= 32<<20 {
			return Result{Err: errors.New("native artifact limit exceeded")}
		}
		total += len(data)
		if total > NativeBatchBytes {
			return Result{Err: errors.New("native batch limit exceeded")}
		}
	}
	return runNativeSandbox(ctx, profile, request)
}

// nativeDeadline applies one bounded lifetime to scanner setup and execution.
func nativeDeadline(ctx context.Context, kind string, snapshot *EvidenceArchive, clamCPU int) (context.Context, context.CancelFunc) {
	timeout := 60 * time.Second
	if kind == "clamav" {
		timeout = time.Duration(clamCPU+60) * time.Second
	}
	if snapshot != nil {
		timeout = max(timeout, snapshot.scanWindow())
	}
	return context.WithTimeout(ctx, timeout)
}

func clamAVScanTiming(request NativeRequest) (fileSeconds, cpuSeconds int) {
	var largest int64
	for _, data := range request.Artifacts {
		largest = max(largest, int64(len(data)))
	}
	if request.APKSnapshot != nil {
		largest = request.APKSnapshot.Size()
	}
	// Scale by complete input size. This is independent of archive expansion.
	fileSeconds = clamAVFileScanSeconds + int(largest>>18)
	if request.LargeAPK {
		fileSeconds = max(180, fileSeconds)
	}
	if request.ClamAVExpandArchive {
		fileSeconds = max(420, fileSeconds)
	}
	if request.retryClamAV {
		fileSeconds = max(1200, fileSeconds)
	}
	if request.longClamAV {
		if request.LargeAPK {
			fileSeconds = max(fileSeconds, 3*60*60)
		} else {
			fileSeconds = max(fileSeconds, 2*60*60)
		}
	}
	return fileSeconds, max(240, 60+max(1, len(request.Artifacts))*fileSeconds)
}
