package investigation

import (
	"context"
	"errors"
	"os"

	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/reporting"
	"github.com/earendel-dev/guard/core/vault"
)

func finalizeOfflineCancellation(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log, logPath string, result **model.Report, path *string, returnError *error) {
	cancellation := ctx.Err()
	if cancellation == nil || !errors.Is(*returnError, cancellation) {
		return
	}
	if scope := offlineScope(ctx); scope != nil {
		scope.stopAndCheck()
		if scope.tampered.Load() || scope.recorded {
			return
		}
	}
	r.Checks = append(r.Checks, model.Check{ID: "offline-interruption", Status: "PARTIAL", Tool: "guard-offline",
		Reason: "Offline work was cancelled or reached its deadline. The signed case contains the material preserved before interruption."})
	if err := log.Append("offline-interruption", v.ID, "CANCELLED"); err != nil {
		*returnError = errors.Join(*returnError, err)
		return
	}
	if err := finalizeOffline(ctx, v, r, log, logPath); err != nil {
		*returnError = errors.Join(*returnError, err)
		return
	}
	*result, *path = r, v.Root
}

func finalizeOffline(ctx context.Context, v *vault.Vault, r *model.Report, log *audit.Log, logPath string) error {
	if err := recordOfflineIntegrity(ctx, v, r, log); err != nil {
		return err
	}
	if err := finalizeCase(v, r, log, logPath, "offline-session"); err != nil {
		return err
	}
	if scope := offlineScope(ctx); scope != nil {
		scope.finalized = true
	}
	return nil
}

func finalizeCase(v *vault.Vault, r *model.Report, log *audit.Log, logPath, event string) error {
	bindFindingEvidence(r, v.Entries)
	r.Finalize()
	if err := log.Append(event, v.ID, r.Conclusion); err != nil {
		return err
	}
	if err := log.Close(); err != nil {
		return err
	}
	data, err := log.ReadVerified()
	if err != nil {
		return err
	}
	if err = v.Put("audit.jsonl", data); err != nil {
		return err
	}
	if err = reporting.WriteCase(v, r); err != nil {
		return err
	}
	if _, err = v.Finalize(); err != nil {
		return err
	}
	if err = os.Remove(logPath); err != nil {
		return err
	}
	_, err = vault.Verify(v.Root)
	return err
}
