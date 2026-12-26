package modules

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"net/netip"
	"path/filepath"
	"time"
)

// IOCSigner refers to a verified leaf certificate, never a chain, a stamp or an asserted package identity.
type IOCSigner struct {
	Artifact string `json:"artifact"`
	SHA256   string `json:"sha256"`
	SHA1     string `json:"sha1,omitempty"`
	MD5      string `json:"md5,omitempty"`
}

// IOCResponse reports supported/unsupported scope independently from findings.
type IOCResponse struct {
	ReferencePaths     int                           `json:"reference_paths,omitempty"`
	ReferenceRejected  int                           `json:"reference_rejected,omitempty"`
	ReferenceMode      bool                          `json:"reference_mode,omitempty"`
	PackageFileMatches map[string]string             `json:"package_file_matches,omitempty"`
	Schema             int                           `json:"schema"`
	Status             string                        `json:"status"`
	Supported          int                           `json:"supported_patterns"`
	Unsupported        int                           `json:"unsupported_patterns"`
	Unassessed         int                           `json:"unassessed_patterns"`
	ArtifactCount      int                           `json:"artifact_count"`
	Inactive           int                           `json:"inactive_indicators"`
	Findings           []model.Finding               `json:"findings"`
	PatternCoverage    map[string]model.PatternCount `json:"pattern_coverage,omitempty"`
	NumericHosts       map[string]string             `json:"numeric_hosts,omitempty"`
	CertificateMatches map[string]string             `json:"certificate_matches,omitempty"`
	PackageMatches     map[string]string             `json:"package_matches,omitempty"`
	Limitations        []string                      `json:"limitations"`
	Isolation          string                        `json:"isolation"`
}

// RunIOC requires OS isolation for optional untrusted intelligence; no Windows fallback exists.
func RunIOC(ctx context.Context, python, pythonHash, script, scriptHash string, profile *process.SandboxConfig, bundle json.RawMessage, artifacts, hashes map[string]string, now time.Time) (IOCResponse, error) {
	return RunIOCWithFiles(ctx, python, pythonHash, script, scriptHash, profile, bundle, artifacts, hashes, nil, now)
}

func RunIOCWithFiles(ctx context.Context, python, pythonHash, script, scriptHash string, profile *process.SandboxConfig, bundle json.RawMessage, artifacts, hashes, files map[string]string, now time.Time) (IOCResponse, error) {
	return RunIOCWithSigners(ctx, python, pythonHash, script, scriptHash, profile, bundle, artifacts, hashes, files, nil, false, now)
}

func RunIOCWithSigners(ctx context.Context, python, pythonHash, script, scriptHash string, profile *process.SandboxConfig, bundle json.RawMessage, artifacts, hashes, files map[string]string, signers []IOCSigner, complete bool, now time.Time) (IOCResponse, error) {
	return runIOC(ctx, python, pythonHash, script, scriptHash, profile, bundle, artifacts, hashes, files, signers, complete, now, "")
}

// RunIOCReferences keeps path and log observations separate from executable
// identity, package inventory, network matches and primary coverage.
func RunIOCReferences(ctx context.Context, python, pythonHash, script, scriptHash string, profile *process.SandboxConfig, bundle json.RawMessage, artifacts map[string]string, now time.Time) (IOCResponse, error) {
	return runIOC(ctx, python, pythonHash, script, scriptHash, profile, bundle, artifacts, nil, nil, nil, false, now, "android-references")
}

func runIOC(ctx context.Context, python, pythonHash, script, scriptHash string, profile *process.SandboxConfig, bundle json.RawMessage, artifacts, hashes, files map[string]string, signers []IOCSigner, complete bool, now time.Time, mode string) (IOCResponse, error) {
	var response IOCResponse
	if profile == nil {
		return response, errors.New("IOC analysis requires the Linux OS sandbox")
	}
	for _, component := range []struct{ path, hash string }{{python, pythonHash}, {script, scriptHash}} {
		if !filepath.IsAbs(component.path) || len(component.hash) != 64 {
			return response, errors.New("IOC module provenance missing")
		}
		actual, e := integrity.Digest(component.path)
		if e != nil || actual != component.hash {
			return response, errors.New("IOC module integrity mismatch")
		}
	}
	index := map[[2]string]bool{}
	for _, row := range signers {
		if files[row.Artifact] == "" || !apkSignerDigest.MatchString(row.SHA256) || (row.SHA1 != "" && !apkSHA1Fingerprint.MatchString(row.SHA1)) || (row.MD5 != "" && !apkLegacyFingerprint.MatchString(row.MD5)) {
			return response, errors.New("unbound APK signer")
		}
		index[[2]string{row.Artifact, row.SHA256}] = true
		if row.SHA1 != "" {
			index[[2]string{row.Artifact, row.SHA1}] = true
		}
		if row.MD5 != "" {
			index[[2]string{row.Artifact, row.MD5}] = true
		}
	}
	input, e := encodeInput(inputRequest{Schema: 1, Mode: mode, Signers: signers, SignersComplete: complete, Bundle: bundle, Artifacts: artifacts, ArtifactHashes: hashes, FileHashes: files, Now: now.UTC().Format(time.RFC3339)}, 24<<20)
	if e != nil {
		return response, e
	}
	if len(input) > 24<<20 {
		return response, errors.New("IOC analysis input limit exceeded")
	}
	out := process.RunPythonSandbox(ctx, *profile, python, pythonHash, script, scriptHash, input, process.PythonLimits{MemoryMiB: 512, CPUSeconds: 15, OutputBytes: 4 << 20, Timeout: 30 * time.Second})
	if out.Err != nil {
		return response, workerFailure("ioc", out, out.Err)
	}
	if out.Truncated {
		return response, workerFailure("ioc", out, errors.New("IOC output limit exceeded; analysis incomplete"))
	}
	if e = json.Unmarshal(out.Output, &response); e != nil {
		return response, workerFailure("ioc", out, e)
	}
	if response.Schema != 1 || (response.Status != "COMPLETED" && response.Status != "PARTIAL") || response.Supported < 0 || response.Unsupported < 0 || response.Unassessed < 0 || response.Unassessed > response.Supported || response.ArtifactCount != len(artifacts)+len(files) || response.Inactive < 0 || len(response.Findings) > 10000 || ((response.Unsupported > 0 || response.Unassessed > 0) && response.Status != "PARTIAL") {
		return response, errors.New("IOC response scope invalid")
	}
	if response.ReferenceMode != (mode != "") || response.ReferenceMode && (response.Status != "PARTIAL" || response.ReferencePaths < 0 || response.ReferenceRejected < 0 || response.ReferencePaths+response.ReferenceRejected > 200000 || response.Supported != response.Unassessed || response.Supported > 0 && response.PatternCoverage == nil) {
		return response, errors.New("invalid reference coverage")
	}
	if response.PatternCoverage != nil {
		supported, incomplete := 0, 0
		for kind, count := range response.PatternCoverage {
			switch kind {
			case "domain-name:value", "ipv4-addr:value", "url:value", "app:id", "android-app:package_name", "android-property:name", "file:hashes.sha256", "file:name", "file:path", "email-addr:value", "process:name", "app:cert.sha256", "app:cert.sha1", "app:cert.md5", "configuration-profile:id":
			default:
				return response, errors.New("unknown pattern family")
			}
			if count.Supported <= 0 || count.Supported > 100000 || count.Incomplete < 0 || count.Incomplete > count.Supported {
				return response, errors.New("invalid pattern coverage")
			}
			supported += count.Supported
			incomplete += count.Incomplete
		}
		if supported != response.Supported || incomplete != response.Unassessed {
			return response, errors.New("inconsistent pattern counts")
		}
	}
	packageFileCitations := map[string]bool{}
	hostCitations := map[string]bool{}
	certificateCitations := map[string]bool{}
	packageCitations := make(map[string]bool, len(response.PackageMatches))
	for _, finding := range response.Findings {
		if kind, ok := response.PackageFileMatches[finding.ID]; ok {
			if (kind != "file:name" && kind != "file:path") || (finding.Artifact != "packages.txt" && finding.Artifact != "permissions.txt") ||
				files[finding.Artifact] != "" || packageFileCitations[finding.ID] ||
				response.PackageMatches[finding.ID] != "" || response.NumericHosts[finding.ID] != "" || response.CertificateMatches[finding.ID] != "" {
				return response, errors.New("invalid package file reference")
			}
			packageFileCitations[finding.ID] = true
		}
		if host, ok := response.NumericHosts[finding.ID]; ok {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is4() || hostCitations[finding.ID] || files[finding.Artifact] != "" || response.PackageMatches[finding.ID] != "" {
				return response, errors.New("invalid numeric domain citation")
			}
			hostCitations[finding.ID] = true
		}
		if digest, ok := response.CertificateMatches[finding.ID]; ok {
			if certificateCitations[finding.ID] || !index[[2]string{finding.Artifact, digest}] {
				return response, errors.New("invalid signer citation")
			}
			certificateCitations[finding.ID] = true
		}
		if len(finding.Artifact) < 5 {
			return response, errors.New("IOC citation missing")
		}
		if _, ok := files[finding.Artifact]; ok {
			if _, hasPackage := response.PackageMatches[finding.ID]; hasPackage {
				return response, errors.New("binary file cited as package inventory")
			}
			continue
		}
		name := finding.Artifact[:len(finding.Artifact)-4]
		if _, ok := artifacts[name]; !ok || finding.Artifact != name+".txt" {
			return response, errors.New("IOC citation outside captured evidence")
		}
		if identity, ok := response.PackageMatches[finding.ID]; ok {
			if name != "packages" || identity == "" || len(identity) > 2048 || packageCitations[finding.ID] {
				return response, errors.New("IOC package match citation invalid")
			}
			packageCitations[finding.ID] = true
		}
	}
	if len(packageFileCitations) != len(response.PackageFileMatches) {
		return response, errors.New("missing package file citation")
	}
	if len(hostCitations) != len(response.NumericHosts) {
		return response, errors.New("missing numeric domain citation")
	}
	if len(certificateCitations) != len(response.CertificateMatches) {
		return response, errors.New("missing signer citation")
	}
	if len(packageCitations) != len(response.PackageMatches) {
		return response, errors.New("IOC package match lacks a finding citation")
	}
	response.Isolation = "LINUX_NAMESPACE_SECCOMP_RLIMIT"
	return response, nil
}
