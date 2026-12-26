package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
)

func isImportedAPK(sourcePath string) bool {
	return acquisition.IsAPKFile(sourcePath)
}

type importedDEX struct {
	Artifact string `json:"artifact"`
	Member   string `json:"member"`
	SHA256   string `json:"sha256"`
	Size     int    `json:"size"`
}

type importedAPKDEX struct {
	APK    string        `json:"apk_artifact"`
	SHA256 string        `json:"apk_sha256"`
	Status string        `json:"status"`
	Reason string        `json:"reason,omitempty"`
	DEX    []importedDEX `json:"dex"`
}

func analyzeImportedDEX(ctx context.Context, c Config, r *model.Report, v *vault.Vault, log *audit.Log, imported acquisition.Import, prefix string) error {
	if err := checkpointOfflineIntegrity(ctx); err != nil {
		return err
	}
	inventory := prefix + ".dex.json"
	iocID := prefix + "-apk-dex-ioc"
	check := model.Check{ID: prefix + "-dex-derivation", Status: "NOT_AVAILABLE", Reason: "No APK files in the preserved input", Tool: "guard-apk-dex/1"}
	var inputs []string
	fileHashes := map[string]string{}
	if !imported.Complete || imported.SourceIntegrity == "FAILED" {
		check.Status, check.Reason = "NOT_RUN", "Import was incomplete or failed source integrity checks"
	} else {
		rows, names, err := deriveImportedDEX(ctx, imported.Files, v, prefix)
		if err != nil {
			return err
		}
		if len(rows) > 0 {
			inputs = names
			incomplete := 0
			for _, row := range rows {
				fileHashes[row.APK] = row.SHA256
				for _, dex := range row.DEX {
					fileHashes[dex.Artifact] = dex.SHA256
				}
				if row.Status != "COMPLETED" {
					incomplete++
				}
			}
			check.Status = "COMPLETED"
			if incomplete > 0 {
				check.Status = "PARTIAL"
			}
			check.Reason = fmt.Sprintf("%d preserved APKs; %d derived top-level DEX files; %d APKs unprocessed or incompletely processed. See per-APK coverage.", len(rows), len(inputs), incomplete)
			raw, err := json.Marshal(struct {
				Schema int              `json:"schema"`
				APKs   []importedAPKDEX `json:"apks"`
			}{Schema: 1, APKs: rows})
			if err != nil {
				return err
			}
			if err = v.Put(inventory, raw); err != nil {
				return err
			}
			check.Artifact, check.ArtifactSHA256 = inventory, fmt.Sprintf("%x", sha256.Sum256(raw))
		}
	}
	r.Checks = append(r.Checks, check)
	if err := log.Append("analysis", check.ID, check.Status); err != nil {
		return err
	}
	if len(fileHashes) > 0 {
		var loaded database.VerifiedIOC
		var preflightError error
		if ctx.Err() != nil {
			r.Checks = append(r.Checks, model.Check{ID: iocID, Status: "NOT_RUN", Reason: "Session cancelled; APK/DEX hash matching was not started", Tool: "stix2-ioc"})
			if err := log.Append("analysis", iocID, "NOT_RUN"); err != nil {
				return err
			}
		} else {
			if c.IOC != nil {
				var release func()
				loaded, release, preflightError = loadHeldIOC(ctx, c.IOC.Database)
				defer release()
			}
			ioc := iocInputs{artifacts: map[string]string{}, fileHashes: fileHashes, apkScope: prefix, complete: check.Status == "COMPLETED"}
			ioc.bindAPKs(importedAPKSignatureInputs(imported), imported.Complete && imported.SourceIntegrity != "FAILED")
			if err := analyzeIOCInputs(ctx, c, r, v, log, ioc, loaded, preflightError); err != nil {
				return err
			}
		}
	}
	if len(inputs) == 0 {
		return nil
	}
	return analyzeNativeBatches(ctx, c, r, v, log, inputs, check.Status == "COMPLETED", prefix+"-dex-", nil, nil)
}

func deriveImportedDEX(ctx context.Context, files []acquisition.ImportedFile, v *vault.Vault, prefix string) ([]importedAPKDEX, []string, error) {
	var rows []importedAPKDEX
	var inputs []string
	for _, file := range files {
		if file.Status != "PRESERVED" || !isImportedAPK(file.Path) {
			continue
		}
		row := importedAPKDEX{APK: file.Artifact, SHA256: file.SHA256, DEX: []importedDEX{}}
		available, diskError := storage.AvailableBytes(v.Root)
		if ctx.Err() != nil {
			row.Status, row.Reason = "NOT_RUN", "Analysis was cancelled"
		} else if diskError != nil || available < apkFinalizationReserve+acquisition.MaxAPKDEXBytes {
			row.Status, row.Reason = "NOT_RUN", "Insufficient or unverified storage for DEX derivation and case finalization"
		} else {
			budget := acquisition.APKDEXBudget{Bytes: acquisition.MaxAPKDEXBytes, Members: maxDEXFiles - len(inputs)}
			var members map[string][]byte
			var err error
			if len(file.Chunks) > 0 {
				reader := acquisition.NewSealedChunkReader(ctx, v, file.Chunks, file.Size)
				members, err = budget.ExtractAvailableReader(ctx, reader, file.Size)
				reader.Close()
			} else {
				data, readErr := v.ReadVerified(file.Artifact)
				if readErr != nil {
					return nil, nil, readErr
				}
				if int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
					return nil, nil, errors.New("saved APK does not match the import inventory")
				}
				members, err = budget.ExtractAvailable(ctx, data)
			}
			row.Status = "COMPLETED"
			if err != nil {
				row.Status, row.Reason = "PARTIAL", err.Error()
			}
			names := make([]string, 0, len(members))
			for member := range members {
				names = append(names, member)
			}
			sort.Strings(names)
			for i, member := range names {
				content := members[member]
				name := fmt.Sprintf("%s.dex.%04d.%03d.dex", prefix, len(rows), i)
				if err := v.Put(name, content); err != nil {
					return nil, nil, err
				}
				row.DEX = append(row.DEX, importedDEX{Artifact: name, Member: member, SHA256: fmt.Sprintf("%x", sha256.Sum256(content)), Size: len(content)})
				inputs = append(inputs, name)
			}
		}
		rows = append(rows, row)
	}
	return rows, inputs, nil
}
