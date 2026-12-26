//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

var artifactBasename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$`)

// runNativeSandbox mounts only an approved scanner/runtime and immutable current-case bytes.
func runNativeSandbox(ctx context.Context, profile SandboxConfig, request NativeRequest) Result {
	var clamAVSeconds, clamCPU, bytecodeGrace int
	if request.Kind == "clamav" {
		clamAVSeconds, clamCPU = clamAVScanTiming(request)
		bytecodeGrace = clamAVExitGrace(request, clamAVSeconds)
		clamCPU += bytecodeGrace
	}
	ctx, cancel := nativeDeadline(ctx, request.Kind, request.APKSnapshot, clamCPU)
	defer cancel()
	helper, helperErr := integrity.SampleFileLimit(ctx, "/usr/bin/bwrap", 64<<20)
	if helperErr != nil || helper.SHA256 != profile.BubblewrapSHA256 || len(profile.BubblewrapSHA256) != 64 {
		return Result{Err: errors.New("native sandbox helper integrity mismatch")}
	}
	binary := YaraScannerPath(request.YaraExecutable)
	libraries := []string{"libyara.so.10", "libc.so.6", "libcrypto.so.3", "libmagic.so.1", "libjansson.so.4", "libm.so.6", "liblzma.so.5", "libbz2.so.1.0", "libz.so.1", "libsmartcols.so.1"}
	if request.Kind == "yara" && request.YaraExecutable != "" {
		if !filepath.IsAbs(request.YaraExecutable) || request.ExecutableSHA256 != YaraReviewedSHA256 {
			return Result{Err: errors.New("unreviewed private YARA executable")}
		}
		libraries = libraries[1:] // the reviewed scanner links libyara statically
	}
	memory, cpu, scratch := 512, 30, 16
	var clamFileBytes, clamScanBytes int64
	format := request.RulesFormat
	if request.Kind == "clamav" {
		binary = ClamAVScannerPath(request.ClamAVRuntime)
		memory, cpu = 2048, clamCPU
		size := int64(0)
		if request.LargeAPK {
			for _, data := range request.Artifacts {
				size = int64(len(data))
			}
			if request.APKSnapshot != nil {
				size = request.APKSnapshot.Size()
			}
		}
		clamFileBytes, clamScanBytes, scratch = ClamAVProfile(size, request.LargeAPK)
		if request.retryClamAV {
			clamFileBytes, clamScanBytes = ClamAVRetryProfile(size, request.LargeAPK)
		} else if request.ClamAVExpandArchive {
			clamFileBytes, clamScanBytes = ClamAVExpandedFileBytes, ClamAVExpandedScanBytes
		}
		libraries = []string{"libclamav.so.12", "libc.so.6", "libmspack.so.0", "libssl.so.3", "libcrypto.so.3", "libz.so.1", "libbz2.so.1.0", "libpcre2-8.so.0", "libxml2.so.2", "libjson-c.so.5", "libm.so.6", "libgcc_s.so.1", "libicuuc.so.74", "liblzma.so.5", "libicudata.so.74", "libstdc++.so.6", "libsmartcols.so.1"}
		if request.ClamAVRuntime != "" {
			if !filepath.IsAbs(request.ClamAVRuntime) || request.ExecutableSHA256 != ClamAVVendorScannerSHA256 {
				return Result{Err: errors.New("unreviewed vendor ClamAV runtime")}
			}
			libraries = []string{"libc.so.6", "libm.so.6", "libgcc_s.so.1", "libstdc++.so.6", "libsmartcols.so.1"}
		}
		switch format {
		case "hdb", "ndb", "ldb", "cvd", "cld":
		default:
			return Result{Err: errors.New("ClamAV database format not approved")}
		}
	} else if format != "yar" && format != "yara" {
		return Result{Err: errors.New("only reviewed YARA source rules are accepted")}
	}
	address := uint64(memory) << 20
	if request.APKSnapshot != nil {
		size := request.APKSnapshot.Size()
		address += uint64(size)
		if request.Kind == "yara" {
			cpu = max(cpu, 30+int(size>>23))
		}
	}
	ruleFiles := append([]NativeRules{{Path: request.RulesPath, SHA256: request.RulesSHA256, Format: format}}, request.AdditionalRules...)
	if _, err := MobileHashSet(request.AdditionalRules); err != nil {
		return Result{Err: err}
	}
	vendorBytecode := false
	totalRules := int64(0)
	seenRules := map[string]bool{}
	for _, rule := range ruleFiles {
		if request.Kind == "clamav" && ClamAVBytecodeDatabase(rule) {
			if request.ClamAVRuntime == "" || vendorBytecode {
				return Result{Err: errors.New("the signed bytecode database requires the reviewed vendor ClamAV runtime")}
			}
			vendorBytecode = true
		}
		if request.Kind == "clamav" {
			switch rule.Format {
			case "hsb": // Validated by MobileHashSet above. Never a primary database.
			case "hdb", "ndb", "ldb", "cvd", "cld":
			default:
				return Result{Err: errors.New("additional ClamAV database format not approved")}
			}
		}
		info, e := os.Lstat(rule.Path)
		if e != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 || seenRules[rule.SHA256] {
			return Result{Err: errors.New("invalid or duplicated database file")}
		}
		seenRules[rule.SHA256] = true
		totalRules += info.Size()
		if totalRules > 512<<20 {
			return Result{Err: errors.New("combined database size exceeds 512 MiB")}
		}
	}
	// Reserve headroom for Core and sealed snapshots before loading a signature database.
	// Insufficient RAM is a visible failure, never a smaller silent scan. Include
	// two 64 MiB executable snapshots and their bubblewrap data-mount copies.
	required := memory + 256 + scratch + int((totalRules+(1<<20)-1)>>20)
	release, err := nativeSlots.acquire(ctx, required)
	if err != nil {
		return Result{Err: err}
	}
	defer release()
	filter, e := sealedFilter()
	if e != nil {
		return Result{Err: e}
	}
	defer filter.Close()
	rules, e := sealedComponent(ctx, request.RulesPath, request.RulesSHA256, 256<<20)
	if e != nil {
		return Result{Err: e}
	}
	defer rules.Close()
	files := []*os.File{filter, rules}
	defer func() {
		for _, f := range files[2:] {
			f.Close()
		}
	}()
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "LANG", "C", "--setenv", "TZ", "UTC", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64"}
	for _, component := range []struct{ path, hash, target string }{{binary, request.ExecutableSHA256, "/engine/tool"}, {"/usr/bin/prlimit", profile.PrlimitSHA256, "/usr/bin/prlimit"}} {
		snapshot, err := sealedComponent(ctx, component.path, component.hash, 64<<20)
		if err != nil {
			return Result{Err: err}
		}
		files = append(files, snapshot)
		args = append(args, "--perms", "0500", "--ro-bind-data", fmt.Sprint(len(files)+2), component.target)
	}
	if request.Kind == "clamav" {
		// The distro vendor certificate is required even for local custom signatures.
		// Expose this certificate only, never the host configuration or CA directory.
		const certificatePath = "/etc/clamav/certs/clamav.crt"
		if request.ClamAVRuntime == "" {
			args = append(args, "--ro-bind", certificatePath, certificatePath)
		} else {
			cert, err := sealedComponent(ctx, certificatePath, ClamAVVendorCertSHA256, 1<<20)
			if err != nil {
				return Result{Err: fmt.Errorf("vendor ClamAV certificate: %w", err)}
			}
			files = append(files, cert)
			args = append(args, "--ro-bind-data", fmt.Sprint(len(files)+2), "/usr/local/etc/certs/clamav.crt")
			for _, library := range ClamAVVendorFiles()[1:] {
				snapshot, err := sealedComponent(ctx, filepath.Join(request.ClamAVRuntime, library.Name), library.SHA256, 32<<20)
				if err != nil {
					return Result{Err: fmt.Errorf("vendor ClamAV library %s: %w", library.Name, err)}
				}
				files = append(files, snapshot)
				args = append(args, "--ro-bind-data", fmt.Sprint(len(files)+2), filepath.Join("/usr/local/lib", library.Name))
			}
		}
	}
	for _, name := range libraries {
		path := "/usr/lib/x86_64-linux-gnu/" + name
		source, err := filepath.EvalSymlinks(path)
		if err != nil {
			return Result{Err: fmt.Errorf("scanner runtime unavailable: %s", name)}
		}
		args = append(args, "--ro-bind", source, path)
	}
	loader, e := filepath.EvalSymlinks("/usr/lib64/ld-linux-x86-64.so.2")
	if e != nil {
		return Result{Err: e}
	}
	ruleName := "/rules/current." + format
	args = append(args, "--ro-bind", loader, "/usr/lib64/ld-linux-x86-64.so.2", "--ro-bind-data", "4", ruleName)
	primaryInfo, e := rules.Stat()
	if e != nil {
		return Result{Err: e}
	}
	remainingRules := int64(512<<20) - primaryInfo.Size()
	for i, rule := range request.AdditionalRules {
		snapshot, e := sealedComponent(ctx, rule.Path, rule.SHA256, remainingRules)
		if e != nil {
			return Result{Err: e}
		}
		files = append(files, snapshot)
		info, e := snapshot.Stat()
		if e != nil {
			return Result{Err: e}
		}
		remainingRules -= info.Size()
		args = append(args, "--ro-bind-data", fmt.Sprint(len(files)+2), fmt.Sprintf("/rules/extra.%02d.%s", i, rule.Format))
	}
	if len(request.AdditionalRules) > 0 {
		ruleName = "/rules"
	}
	names := make([]string, 0, len(request.Artifacts))
	for name := range request.Artifacts {
		if !artifactBasename.MatchString(name) {
			return Result{Err: errors.New("unsafe scanner artifact name")}
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		snapshot, e := sealedBytes("guard-artifact", request.Artifacts[name])
		if e != nil {
			return Result{Err: e}
		}
		files = append(files, snapshot)
		args = append(args, "--ro-bind-data", fmt.Sprint(len(files)+2), "/evidence/"+name)
	}
	if snapshot := request.APKSnapshot; snapshot != nil {
		name := request.APKName
		if !artifactBasename.MatchString(name) {
			return Result{Err: errors.New("unsafe whole APK snapshot name")}
		}
		if err := mountEvidence(snapshot, "/evidence/"+name, &args, &files); err != nil {
			return Result{Err: err}
		}
		names = append(names, name)
	}
	fileLimit := int64(scratch) << 20
	if request.Kind == "clamav" {
		// ClamAV compares RLIMIT_FSIZE with both scanner options. The
		// aggregate size of writable /tmp is still enforced by tmpfs.
		fileLimit = max(clamFileBytes, clamScanBytes)
	}
	args = append(args, "--proc", "/proc", "--dev", "/dev", "--size", fmt.Sprint(scratch<<20), "--tmpfs", "/tmp", "--chdir", "/tmp", "--remount-ro", "/", "--seccomp", "3", "--", "/usr/bin/prlimit", fmt.Sprintf("--as=%d:%d", address, address), fmt.Sprintf("--cpu=%d:%d", cpu, cpu), "--nofile=256:256", fmt.Sprintf("--fsize=%d:%d", fileLimit, fileLimit), "--core=0:0", "--nproc=1:1")
	if request.APKSnapshot != nil {
		args = append(args, fmt.Sprintf("--data=%d:%d", memory<<20, memory<<20))
	}
	args = append(args, "--", "/engine/tool")
	if request.Kind == "yara" {
		args = append(args, fmt.Sprintf("--timeout=%d", cpu), ruleName, "/evidence/"+names[0])
	} else {
		args = append(args, "--recursive", "--stdout", "--no-summary", "--allmatch", "--tempdir=/tmp",
			fmt.Sprintf("--max-filesize=%d", clamFileBytes), fmt.Sprintf("--max-scansize=%d", clamScanBytes), fmt.Sprintf("--max-scantime=%d", clamAVSeconds*1000),
			fmt.Sprintf("--max-files=%d", ClamAVArchiveMemberLimit(request.LargeAPK)), "--alert-exceeds-max=yes", "--database="+ruleName)
		if vendorBytecode {
			bytecodeMillis := clamAVBytecodeMillis(request, clamAVSeconds)
			args = append(args, "--bytecode=yes", "--bytecode-mode=ForceInterpreter", "--bytecode-unsigned=no",
				fmt.Sprintf("--bytecode-timeout=%d", bytecodeMillis))
			if len(names) > 1 {
				// ClamAV 1.5.5 emits the outer file name before calling the scanner.
				args = append(args, "--verbose")
			}
		} else {
			args = append(args, "--bytecode=no")
		}
		if request.LargeAPK {
			args = append(args, fmt.Sprintf("--pcre-max-filesize=%d", clamFileBytes))
		}
		args = append(args, "/evidence")
	}
	buffer := &cappedBuffer{max: 4 << 20}
	var writer io.Writer = buffer
	if request.Kind == "clamav" && len(names) > 1 {
		progress := make(chan struct{}, 1)
		idle := time.Duration(clamAVSeconds+60+bytecodeGrace) * time.Second
		batchCtx, stop := withProgressTimeout(ctx, idle, progress, ErrNativeScannerStalled)
		defer stop(nil)
		ctx = batchCtx
		writer = &clamAVProgress{out: buffer, expected: request.Artifacts, progress: progress}
	}
	command := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	command.ExtraFiles = files
	command.Env = []string{"PATH=/usr/bin:/bin"}
	command.Dir = "/"
	result := collectOutput(ctx, command, nil, buffer, writer)
	if errors.Is(context.Cause(ctx), ErrNativeScannerStalled) {
		result.Err = ErrNativeScannerStalled
	}
	if result.Err != nil && strings.Contains(string(result.Output), "namespace") {
		result.Err = fmt.Errorf("native sandbox refused; no fallback: %w", result.Err)
	}
	return checkEvidenceRead(request.APKSnapshot, result)
}

// The engine can enter its interpreter shortly before the scan deadline.
// Reserve one final call for the whole worker so it can report limits before
// the outer CPU or progress watchdog kills it. Both scanner limits stay fixed.
func clamAVExitGrace(request NativeRequest, fileSeconds int) int {
	// Round the outer watchdog up, never the engine's millisecond option.
	return (clamAVBytecodeMillis(request, fileSeconds) + 999) / 1000
}

// The pinned ClamAV 1.5.5 interpreter computes bytecode_timeout * 1000
// in uint32 before adding it to a 64-bit timeval on Linux amd64.
// See libclamav/bytecode_priv.h and libclamav/bytecode_vm.c.
const clamAVMaxBytecodeMillis = (1<<32 - 1) / 1000

func clamAVBytecodeMillis(request NativeRequest, fileSeconds int) int {
	if request.ClamAVRuntime == "" {
		return 0
	}
	allowance := clamAVBytecodeSeconds(fileSeconds) * 1000
	if request.retryClamAV {
		allowance = min(900, fileSeconds-45) * 1000
	}
	if request.longClamAV {
		ceiling := 60 * 60 * 1000
		if request.LargeAPK {
			ceiling = clamAVMaxBytecodeMillis
		}
		allowance = min((fileSeconds-45)*1000, ceiling)
	}
	if ClamAVBytecodeDatabase(NativeRules{Path: request.RulesPath, Format: request.RulesFormat}) {
		return allowance
	}
	for _, rule := range request.AdditionalRules {
		if ClamAVBytecodeDatabase(rule) {
			return allowance
		}
	}
	return 0
}

// Allocate time from the existing per-file window. A slow signed signature
// must still leave time for the rest of the scan and the final file result.
func clamAVBytecodeSeconds(fileSeconds int) int {
	return min(fileSeconds-45, 360)
}

// Only a complete result for an admitted path extends a running batch.
type clamAVProgress struct {
	out      io.Writer
	expected map[string][]byte
	progress chan<- struct{}
	line     [1024]byte
	length   int
}

func (p *clamAVProgress) Write(data []byte) (int, error) {
	for remaining := data; len(remaining) > 0; {
		line, rest, newline := bytes.Cut(remaining, []byte{'\n'})
		p.length += copy(p.line[p.length:], line)
		if newline {
			if p.length < len(p.line) {
				p.observe(bytes.TrimSuffix(p.line[:p.length], []byte{'\r'}))
			}
			p.length = 0
		}
		remaining = rest
	}
	return p.out.Write(data)
}

func (p *clamAVProgress) observe(line []byte) {
	line, ok := bytes.CutPrefix(line, []byte("/evidence/"))
	if !ok {
		return
	}
	name, status, ok := bytes.Cut(line, []byte(": "))
	if _, present := p.expected[string(name)]; !ok || !present ||
		!bytes.Equal(status, []byte("OK")) && !bytes.Equal(status, []byte("Empty file")) &&
			!bytes.HasSuffix(status, []byte(" FOUND")) && !bytes.HasSuffix(status, []byte(" ERROR")) {
		return
	}
	select {
	case p.progress <- struct{}{}:
	default:
	}
}
