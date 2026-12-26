package investigation

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

// appendImportSourceChecks distinguishes local capture integrity from upstream claims and hash records.
func appendImportSourceChecks(r *model.Report, v *vault.Vault, imported acquisition.Import) error {
	check := model.Check{ID: "source-acquisition-hashes", Status: "INCONCLUSIVE", Reason: "No upstream plaintext hash inventory; local captured-byte hashes do not authenticate the original acquisition", Tool: "guard-import", Artifact: "androidqf.import.json"}
	switch imported.SourceIntegrity {
	case "VERIFIED_HASH_RECORDS":
		check.Status = "COMPLETED"
		check.Reason = "Every upstream plaintext hash record and every listed file agrees; unkeyed hashes establish consistency, not publisher identity"
	case "PARTIAL_HASH_COVERAGE":
		check.Status = "PARTIAL"
		check.Reason = "Available upstream hashes cover the referenced data or a verified collector log prefix. Some original bytes are outside that coverage."
	case "FAILED":
		check.Status = "FAILED"
		check.Reason = "Upstream hash inventory is malformed, contradictory or mismatched; analysis blocked"
	}
	r.Checks = append(r.Checks, check)
	metadata := []acquisition.ImportedFile{}
	var properties []acquisition.ImportedFile
	var selinux []acquisition.ImportedFile
	auxiliary := map[string][]acquisition.ImportedFile{}
	logcat := map[string][]acquisition.ImportedFile{}
	for _, file := range imported.Files {
		if file.Status != "PRESERVED" {
			continue
		}
		switch path.Base(file.Path) {
		case "acquisition.json":
			metadata = append(metadata, file)
		case "getprop.txt":
			properties = append(properties, file)
		case "selinux.txt":
			selinux = append(selinux, file)
		case "dumpsys.txt", "env.txt":
			name := path.Base(file.Path)
			auxiliary[name] = append(auxiliary[name], file)
		case "logcat.txt", "logcat_old.txt":
			name := path.Base(file.Path)
			logcat[name] = append(logcat[name], file)
		}
	}
	check = model.Check{ID: "source-acquisition-status", Status: "INCONCLUSIVE", Reason: "No unique acquisition metadata; original tool execution/completeness not established", Tool: "androidqf-source"}
	if len(metadata) == 1 && metadata[0].Size <= 2<<20 {
		data, err := v.Read(metadata[0].Artifact)
		if err != nil {
			return err
		}
		var source struct {
			ModuleResults []struct {
				Module string `json:"module"`
				Status string `json:"status"`
			} `json:"module_results"`
		}
		if json.Unmarshal(data, &source) == nil && len(source.ModuleResults) > 0 && len(source.ModuleResults) <= 1024 {
			check.Status = "PARTIAL"
			check.Reason = "Original tool outcomes are preserved as reported; they are not a new acquisition or independent attestation"
			check.Artifact = metadata[0].Artifact
			for i, module := range source.ModuleResults {
				status := map[string]string{"completed": "COMPLETED", "skipped": "NOT_RUN", "partial": "PARTIAL", "failed": "FAILED"}[module.Status]
				if status == "" {
					status = "NOT_AVAILABLE"
				}
				name := module.Module
				if len(name) > 128 {
					name = name[:128]
				}
				r.Checks = append(r.Checks, model.Check{ID: fmt.Sprintf("source-qf-module-%04d", i), Status: status, Reason: "Original tool reports " + name + "; not independently re-executed", Tool: "androidqf-source", Artifact: metadata[0].Artifact})
			}
		}
	}
	r.Checks = append(r.Checks, check)
	if imported.Complete && imported.SourceIntegrity != "FAILED" && len(properties) != 0 {
		if err := appendAndroidQFDeviceDetails(r, v, properties); err != nil {
			return err
		}
	}
	if imported.Complete && imported.SourceIntegrity != "FAILED" && len(selinux) != 0 {
		check := model.Check{ID: "androidqf-selinux-mode", Tool: "guard-import", Status: "INCONCLUSIVE",
			Reason: "A unique bounded SELinux source is required."}
		if len(selinux) == 1 && selinux[0].Size <= 256 {
			file := selinux[0]
			raw, err := v.Read(file.Artifact)
			if err != nil {
				return err
			}
			check.Artifact, check.ArtifactSHA256 = file.Artifact, file.SHA256
			switch strings.TrimSpace(string(raw)) {
			case "Enforcing":
				check.Status, check.ReasonCode, check.Reason = "COMPLETED", "SELINUX_ENFORCING", "The device reported SELinux enforcing."
			case "Permissive":
				check.Status, check.ReasonCode, check.Reason = "PARTIAL", "SELINUX_PERMISSIVE", "The device reported SELinux permissive."
			case "Disabled":
				check.Status, check.ReasonCode, check.Reason = "PARTIAL", "SELINUX_DISABLED", "The device reported SELinux disabled."
			default:
				check.Reason = "The preserved SELinux output did not identify a supported mode."
			}
		}
		r.Checks = append(r.Checks, check)
	}
	if imported.Complete && imported.SourceIntegrity != "FAILED" && len(logcat) != 0 {
		for _, source := range []struct{ file, id string }{
			{"logcat.txt", "androidqf-logcat-current"}, {"logcat_old.txt", "androidqf-logcat-previous"},
		} {
			check := model.Check{ID: source.id, Tool: "guard-import", Status: "NOT_AVAILABLE", Reason: "The capture contains no output for this boot."}
			switch files := logcat[source.file]; {
			case len(files) == 1 && files[0].Size > 0:
				check.Status, check.Reason = "COMPLETED", "The capture preserved this log file. Contents and time coverage depend on the device buffers."
				check.Artifact, check.ArtifactSHA256 = files[0].Artifact, files[0].SHA256
			case len(files) != 0:
				check.Status, check.Reason = "INCONCLUSIVE", "The capture did not identify one nonempty log file for this boot."
			}
			r.Checks = append(r.Checks, check)
		}
	}
	if imported.Complete && imported.SourceIntegrity != "FAILED" {
		for _, source := range []struct{ file, id, label string }{
			{"dumpsys.txt", "androidqf-dumpsys-file", "Android system diagnostics"},
			{"env.txt", "androidqf-environment-file", "USB debugging environment"},
		} {
			files := auxiliary[source.file]
			if len(files) == 0 {
				continue
			}
			check := model.Check{ID: source.id, Tool: "guard-import", Status: "INCONCLUSIVE",
				Reason: "The capture did not identify one nonempty source for " + source.label + "."}
			if len(files) == 1 && files[0].Size > 0 {
				check.Status, check.Reason = "COMPLETED", "The capture preserved the available "+source.label+"."
				check.Artifact, check.ArtifactSHA256 = files[0].Artifact, files[0].SHA256
			}
			r.Checks = append(r.Checks, check)
		}
	}
	return appendAndroidQFPackageInventory(r, v, imported)
}
