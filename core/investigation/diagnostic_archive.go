package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

const diagnosticInventoryArtifact = "ios.diagnostic.inventory.json"
const diagnosticCrashBodyCheck = "ios-diagnostic-crash-body"

func recordDiagnosticInventory(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log, b vault.Backup) error {
	check := model.Check{ID: "ios-diagnostic-inventory", Status: "NOT_RUN", Tool: "guard-diagnostic-archive/0.3.0", Reason: "A complete unmodified source within the 512 MiB input limit is required"}
	metadata := model.Check{ID: "ios-diagnostic-crash-metadata", Status: "NOT_RUN", Tool: "guard-ios-ips/0.1.0", Reason: "A verified diagnostic archive inventory is required"}
	body := model.Check{ID: diagnosticCrashBodyCheck, Status: "NOT_RUN", Tool: "guard-ios-ips/0.3.0", Reason: "A verified diagnostic archive inventory is required"}
	if b.Complete && b.Size <= 512<<20 && ctx.Err() == nil {
		if err := log.Append("analysis", check.ID, "STARTED"); err != nil {
			return err
		}
		if err := log.Append("analysis", metadata.ID, "STARTED"); err != nil {
			return err
		}
		if err := log.Append("analysis", body.ID, "STARTED"); err != nil {
			return err
		}
		started := time.Now().UTC()
		inventory, err := acquisition.InventoryDiagnosticArchive(ctx, v, b)
		finished := time.Now().UTC()
		check.Started, check.Finished = &started, &finished
		metadata.Started, metadata.Finished = &started, &finished
		body.Started, body.Finished = &started, &finished
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			check.Reason = "Archive inventory cancelled; original remains preserved"
		} else if err != nil {
			check.Status = "FAILED"
			check.Reason = "Archive inventory failed; inspect encrypted diagnostics and the preserved original"
			check.Artifact = "ios.diagnostic.failure.json"
			if err = preserveWorkerFailure(v, check.Artifact, err); err != nil {
				return err
			}
		} else {
			check.Status = "COMPLETED"
			check.Reason = "Archive member names, types and sizes inventoried"
			if inventory.Unsupported != 0 {
				check.Status = "PARTIAL"
				check.Reason = "Inventory includes unsupported member types; no members were extracted"
			}
			check.Artifact = diagnosticInventoryArtifact
			raw, err := json.Marshal(inventory)
			if err != nil {
				return err
			}
			if err = v.Put(check.Artifact, raw); err != nil {
				return err
			}
			check.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
			metadata.Artifact, metadata.ArtifactSHA256 = check.Artifact, check.ArtifactSHA256
			body.Artifact, body.ArtifactSHA256 = check.Artifact, check.ArtifactSHA256
			metadata.Status, metadata.Reason = "NOT_AVAILABLE", "No regular .ips member was present in the verified archive"
			body.Status, body.Reason = "NOT_AVAILABLE", "No supported type 309 crash header was present in the verified archive"
			if coverage := inventory.IPSCoverage; coverage != nil {
				metadata.Status = "COMPLETED"
				if coverage.Parsed != coverage.Files {
					metadata.Status = "PARTIAL"
				}
				metadata.Reason = fmt.Sprintf("%d of %d regular .ips members had supported type 309 metadata. %d unsupported types, %d incomplete or invalid headers and %d over the review limits. Source timestamps and identities are recorded as reported.", coverage.Parsed, coverage.Files, coverage.Unsupported, coverage.Invalid, coverage.Limited)
				if coverage.Parsed != 0 {
					body.Status = "PARTIAL"
					body.Reason = fmt.Sprintf("%d of %d supported crash bodies supplied incident-bound crash context. %d missing bodies, %d invalid bodies, %d without the matching incident and %d over the review limits. The check covers selected process, time, exception and termination fields and bounded frame references for the reported faulting thread.",
						coverage.Body.Parsed, coverage.Parsed, coverage.Body.Missing, coverage.Body.Invalid, coverage.Body.Unbound, coverage.Body.Limited)
				}
			}
		}
	}
	r.Checks = append(r.Checks, check, metadata, body)
	if err := log.Append("analysis", check.ID, check.Status); err != nil {
		return err
	}
	if err := log.Append("analysis", metadata.ID, metadata.Status); err != nil {
		return err
	}
	return log.Append("analysis", body.ID, body.Status)
}
