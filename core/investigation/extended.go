package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/earendel-dev/guard/core/audit"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/policy"
	"github.com/earendel-dev/guard/core/vault"
	"time"
)

// collectExtended captures the opt-in, fixed MVT metadata profile. Every response,
// including failed and truncated output, is preserved before analysis eligibility.
func (s *Service) collectExtended(ctx context.Context, serial string, b *broker.Broker, v *vault.Vault, r *model.Report, log *audit.Log, text, hashes map[string]string, checkpoint func()) error {
	for _, op := range policy.ExtendedOperations() {
		checkpoint()
		check := model.Check{ID: string(op), Status: "NOT_RUN", Reason: "Session cancelled before extended read", Tool: "guard-adb-read-v2"}
		if ctx.Err() == nil {
			s.progressTo("EXTENDED_METADATA")
			started := time.Now().UTC()
			out := b.ReadExtended(ctx, serial, op)
			finished := time.Now().UTC()
			check.Started, check.Finished = &started, &finished
			check.Status, check.Reason = classifyADBRead(out)
			check.Artifact = string(op) + ".txt"
			if err := v.Put(check.Artifact, out.Output); err != nil {
				return err
			}
			sum := sha256.Sum256(out.Output)
			check.ArtifactSHA256 = hex.EncodeToString(sum[:])
			if check.Status == "COMPLETED" {
				text[string(op)] = string(out.Output)
				hashes[string(op)] = check.ArtifactSHA256
			}
		}
		r.Checks = append(r.Checks, check)
		if err := log.Append("acquisition", check.ID, check.Status); err != nil {
			return err
		}
	}
	return nil
}

func acquisitionOperations(extended bool) []policy.Operation {
	operations := policy.Operations()
	if extended {
		operations = append(operations, policy.ExtendedOperations()...)
	}
	return operations
}
