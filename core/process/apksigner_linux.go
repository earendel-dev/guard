//go:build linux && amd64

package process

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/integrity"
)

// APKV1 checks JAR signatures under the AOSP API 26 policy.
func APKV1(ctx context.Context, profile SandboxConfig, root string, apk []byte) string {
	return APKV1Details(ctx, profile, root, apk, nil)
}

// APKV1Details accepts digest triples only from a successful, bounded verification.
func APKV1Details(ctx context.Context, profile SandboxConfig, root string, apk []byte, leaves *[]LegacyLeaf) string {
	return checkAPKV1(ctx, profile, root, apk, leaves, "26")
}

// APKV1Historical checks the older JAR-only scope. It cannot establish
// signing identity under the normal API 26 verification policy.
func APKV1Historical(ctx context.Context, profile SandboxConfig, root string, apk []byte, leaves *[]LegacyLeaf) string {
	return checkAPKV1(ctx, profile, root, apk, leaves, "23")
}

// APKV1Nougat reports independent policy checks for a JAR that declares
// a missing v2 block. Neither result supplies trusted leaves to the matcher.
func APKV1Nougat(ctx context.Context, profile SandboxConfig, root string, apk []byte) (string, string) {
	a := checkAPKV1(ctx, profile, root, apk, nil, "24")
	if ctx.Err() != nil {
		return a, "NOT_RUN"
	}
	return a, checkAPKV1(ctx, profile, root, apk, nil, "25")
}

// APKV1API30 applies a second fixed platform policy to the same JAR bytes.
func APKV1API30(ctx context.Context, profile SandboxConfig, root string, apk []byte, leaves *[]LegacyLeaf) string {
	return checkAPKV1(ctx, profile, root, apk, leaves, "30")
}

func checkAPKV1(ctx context.Context, profile SandboxConfig, root string, apk []byte, leaves *[]LegacyLeaf, sdk string) string {
	if leaves != nil {
		*leaves = nil
	}
	if (sdk != "30" && sdk != "26" && sdk != "23" && sdk != "24" && sdk != "25") || !filepath.IsAbs(root) || len(apk) == 0 || len(apk) > 256<<20 {
		return "NOT_RUN"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	release, err := nativeSlots.acquire(ctx, 1664)
	if err != nil {
		return "NOT_RUN"
	}
	defer release()
	helper, err := integrity.SampleFileLimit(ctx, "/usr/bin/bwrap", 64<<20)
	if err != nil || helper.SHA256 != profile.BubblewrapSHA256 {
		return "BLOCKED"
	}
	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "LANG", "C", "--setenv", "HOME", "/tmp", "--dev", "/dev", "--proc", "/proc", "--size", "16777216", "--tmpfs", "/tmp", "--chdir", "/tmp", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--ro-bind", "/usr/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "--ro-bind", "/usr/lib64", "/usr/lib64"}
	filter, err := sealedWorkerFilter(true)
	if err != nil {
		return "BLOCKED"
	}
	files := []*os.File{filter}
	args = append(args, "--seccomp", "3")
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	mount := func(src, hash, target string) bool {
		f, e := sealedComponent(ctx, src, hash, 160<<20)
		if e != nil {
			return false
		}
		files = append(files, f)
		args = append(args, "--perms", "0500", "--ro-bind-data", fmt.Sprint(len(files)+2), target)
		return true
	}
	if !mount("/usr/bin/prlimit", profile.PrlimitSHA256, "/limit") {
		return "BLOCKED"
	}
	for _, line := range strings.Split(strings.TrimSpace(signerFiles), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || !mount(filepath.Join(root, fields[1]), fields[0], "/"+fields[2]) {
			return "BLOCKED"
		}
	}
	args = append(args, "--ro-bind-data", "0", "/input.apk", "/limit", "--core=0", "--as=3221225472", "--cpu=90", "--nofile=256", "--fsize=16777216", "--", "/usr/lib/jvm/java-21-openjdk-amd64/bin/java", "-Xint", "-XX:+UseSerialGC", "-XX:ActiveProcessorCount=1", "-XX:CompressedClassSpaceSize=64m", "-XX:-UsePerfData", "-Xmx400m", "-cp", "/usr/share/java/apksigner-31.0.2.jar:/usr/share/java/apksig-0.9.jar", "com.android.apksigner.ApkSignerTool", "verify", "--min-sdk-version", sdk, "--max-sdk-version", sdk, "--verbose", "--print-certs", "/input.apk")
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", args...)
	cmd.Env = []string{"LANG=C"}
	cmd.ExtraFiles = files
	cmd.Stdin = bytes.NewReader(apk)
	out, diag := &cappedBuffer{max: 64 << 10}, &cappedBuffer{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, diag
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil || out.truncated || diag.truncated {
		return "INCOMPLETE"
	}
	if err == nil && bytes.HasPrefix(out.data, []byte("Verifies\nVerified using v1 scheme (JAR signing): true\n")) {
		if leaves != nil {
			*leaves = legacyLeaves(string(out.data))
			if sdk == "23" && len(*leaves) == 0 {
				return "INCOMPLETE"
			}
		}
		return "VERIFIED_API_" + sdk
	}
	if err != nil && bytes.HasPrefix(diag.data, []byte("DOES NOT VERIFY\n")) {
		return "NOT_VERIFIED"
	}
	return "INCOMPLETE"
}

// APKSignerPins returns the same runtime inventory consumed by the sealed mounts.
func APKSignerPins(root string) [][2]string {
	var pins [][2]string
	for _, line := range strings.Split(strings.TrimSpace(signerFiles), "\n") {
		fields := strings.Fields(line)
		pins = append(pins, [2]string{filepath.Join(root, fields[1]), fields[0]})
	}
	return pins
}

// Never extract an asserted identity or trust a DN. Ambiguous output,
// repeated sections and unexpected signer counts supply no fingerprints.
var legacyCount = regexp.MustCompile(`(?m)^Number of signers: ([1-9]|1[0-6])$`)
var legacyBlock = regexp.MustCompile(`(?m)^Signer #([0-9]+) certificate DN: [^\r\n]*\nSigner #([0-9]+) certificate SHA-256 digest: ([0-9a-f]{64})\nSigner #([0-9]+) certificate SHA-1 digest: ([0-9a-f]{40})\nSigner #([0-9]+) certificate MD5 digest: ([0-9a-f]{32})$`)

func legacyLeaves(output string) []LegacyLeaf {
	counts := legacyCount.FindAllStringSubmatch(output, -1)
	matches := legacyBlock.FindAllStringSubmatch(output, -1)
	if len(counts) != 1 || counts[0][1] != fmt.Sprint(len(matches)) || strings.Count(output, " certificate DN: ") != len(matches) || strings.Count(output, " certificate SHA-256 digest: ") != len(matches) {
		return nil
	}
	var leaves []LegacyLeaf
	seen := map[string]bool{}
	for i, m := range matches {
		if m[1] != fmt.Sprint(i+1) || m[1] != m[2] || m[1] != m[4] || m[1] != m[6] || seen[m[3]] {
			return nil
		}
		seen[m[3]] = true
		leaves = append(leaves, LegacyLeaf{m[3], m[5], m[7]})
	}
	return leaves
}
