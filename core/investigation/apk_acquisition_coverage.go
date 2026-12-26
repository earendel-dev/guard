package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/vault"
)

const apkPackageCoverageArtifact = "apk.package-coverage.json"

type apkPackageCoverage struct {
	Package       string            `json:"package"`
	PathCheck     string            `json:"path_check"`
	PathStatus    string            `json:"path_status"`
	ReportedPaths *int              `json:"reported_paths,omitempty"`
	Reads         map[string]string `json:"reads,omitempty"`
	ReadLimit     int               `json:"reads_omitted_by_count_limit,omitempty"`
	Status        string            `json:"status"`
}

type apkPackageCoverageInventory struct {
	Schema            int                  `json:"schema"`
	InventoryComplete bool                 `json:"package_inventory_complete"`
	OmittedPackages   int                  `json:"packages_omitted"`
	Packages          []apkPackageCoverage `json:"packages"`
}

type APKPackageCoverageView struct {
	CaseID    string                      `json:"case_id"`
	SHA256    string                      `json:"sha256"`
	Inventory apkPackageCoverageInventory `json:"inventory"`
}

func (s *Service) APKPackageCoverage(parent context.Context, caseID string) (*APKPackageCoverageView, error) {
	var view *APKPackageCoverageView
	err := s.inspectCaseArtifact(parent, caseID, "OPENING_APK_PACKAGE_COVERAGE", "apk-package-coverage", apkPackageCoverageArtifact,
		func(_ context.Context, opened *vault.Vault, digest string) error {
			for _, entry := range opened.Entries {
				if entry.Name != apkPackageCoverageArtifact {
					continue
				}
				if entry.SHA256 != digest || entry.Size > 4<<20 {
					break
				}
				raw, err := opened.ReadVerified(apkPackageCoverageArtifact)
				if err != nil {
					return err
				}
				var inventory apkPackageCoverageInventory
				if json.Unmarshal(raw, &inventory) != nil || inventory.Schema != 1 || inventory.Packages == nil ||
					len(inventory.Packages) > 4096 || inventory.OmittedPackages < 0 || !validAPKPackageCoverage(inventory.Packages) {
					break
				}
				view = &APKPackageCoverageView{CaseID: opened.ID, SHA256: digest, Inventory: inventory}
				return nil
			}
			return errors.New("invalid signed APK package coverage inventory")
		})
	if err != nil {
		return nil, err
	}
	return view, nil
}

func validAPKPackageCoverage(rows []apkPackageCoverage) bool {
	seen := make(map[string]bool, len(rows))
	for i, row := range rows {
		if !policy.ValidPackageID(row.Package) || seen[row.Package] || row.PathCheck != fmt.Sprintf("apk-paths-%04d", i) ||
			len(row.Reads) > 128 || row.ReadLimit < 0 {
			return false
		}
		if row.ReportedPaths != nil && row.PathStatus == "COMPLETED" &&
			(*row.ReportedPaths > 128 || *row.ReportedPaths != len(row.Reads)+row.ReadLimit) {
			return false
		}
		status := row.Status
		row.finish()
		if row.Status != status {
			return false
		}
		seen[row.Package] = true
	}
	return true
}

func (row *apkPackageCoverage) finish() {
	if row.ReportedPaths == nil || *row.ReportedPaths == 0 || row.PathStatus != "COMPLETED" {
		row.Status = "UNASSESSED"
		return
	}
	complete := 0
	for _, status := range row.Reads {
		if status == "COMPLETED" {
			complete++
		}
	}
	switch {
	case complete == *row.ReportedPaths:
		row.Status = "COMPLETE"
	case complete > 0:
		row.Status = "PARTIAL"
	default:
		row.Status = "NO_COMPLETE_APK"
	}
}

func recordAPKPackageCoverage(v *vault.Vault, r *model.Report, log *audit.Log, rows []apkPackageCoverage, packageCount int, inventoryComplete bool) error {
	complete, partial, noComplete, unassessed := 0, 0, 0, 0
	for i := range rows {
		row := &rows[i]
		row.finish()
		switch row.Status {
		case "COMPLETE":
			complete++
		case "PARTIAL":
			partial++
		case "NO_COMPLETE_APK":
			noComplete++
		default:
			unassessed++
		}
	}
	omitted := packageCount - len(rows)
	raw, err := json.Marshal(apkPackageCoverageInventory{Schema: 1, InventoryComplete: inventoryComplete, OmittedPackages: omitted, Packages: rows})
	if err != nil {
		return err
	}
	status := "PARTIAL"
	if inventoryComplete && complete == packageCount {
		status = "COMPLETED"
	}
	check := model.Check{ID: "apk-package-coverage", Status: status,
		Reason: fmt.Sprintf("%d of %d listed packages yielded every reported APK. %d yielded some parts, %d had known paths but no complete APK, %d had unassessed path coverage and %d were outside the inventory limit. Listed packages follow the device's reported scope.", complete, packageCount, partial, noComplete, unassessed, omitted),
		Tool:   "guard-apk/1", Artifact: apkPackageCoverageArtifact}
	return recordAPK(v, r, log, check, raw)
}

func replayAPKPackageCoverage(v *vault.Vault, report, source *model.Report, mapping map[string]string) error {
	var prior *model.Check
	for _, check := range source.Checks {
		if check.ID != "apk-package-coverage" {
			continue
		}
		if prior != nil || check.Artifact != apkPackageCoverageArtifact || check.Status != "COMPLETED" && check.Status != "PARTIAL" {
			return errors.New("ambiguous historical package coverage")
		}
		prior = &check
	}
	if prior == nil {
		return nil
	}
	raw, err := v.ReadVerified(mapping[prior.Artifact])
	if err != nil || len(raw) > 4<<20 || fmt.Sprintf("%x", sha256.Sum256(raw)) != prior.ArtifactSHA256 {
		return errors.Join(err, errors.New("historical package coverage did not match its signed check"))
	}
	var inventory apkPackageCoverageInventory
	if json.Unmarshal(raw, &inventory) != nil || inventory.Schema != 1 || inventory.Packages == nil ||
		len(inventory.Packages) > 4096 || inventory.OmittedPackages < 0 || !validAPKPackageCoverage(inventory.Packages) {
		return errors.New("invalid historical package coverage inventory")
	}
	complete := inventory.InventoryComplete && inventory.OmittedPackages == 0 &&
		!slices.ContainsFunc(inventory.Packages, func(row apkPackageCoverage) bool { return row.Status != "COMPLETE" })
	if complete != (prior.Status == "COMPLETED") {
		return errors.New("historical package coverage summary contradicts its inventory")
	}
	if err := v.Put(prior.Artifact, raw); err != nil {
		return err
	}
	if prior.Tool != "guard-offline" {
		prior.Reason = "Package coverage recorded during the original acquisition. " + prior.Reason
	}
	prior.Tool = "guard-offline"
	report.Checks = append(report.Checks, *prior)
	return nil
}
