package investigation

import (
	"context"
	"errors"
	"io"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

// Preserve original ZIP metadata for MVT's timestamp parsers. Never reconstruct a
// ZIP with guessed timestamps from the normalized member-analysis tar snapshot.
func snapshotBugreport(ctx context.Context, imported acquisition.Import, v *vault.Vault) (*process.EvidenceArchive, error) {
	c := imported.Container
	if !imported.Complete || c == nil || !c.Complete || c.Size <= 0 || c.Size > 160<<20 || len(c.Chunks) == 0 || len(c.Chunks) > 20 {
		return nil, errors.New("complete preserved original bugreport ZIP required")
	}
	seen := map[string]bool{}
	archive, err := process.NewEvidenceArchive(ctx, func(output io.Writer) error {
		var total int64
		for _, name := range c.Chunks {
			if err := ctx.Err(); err != nil {
				return err
			}
			if seen[name] {
				return errors.New("duplicate original bugreport ZIP chunk")
			}
			seen[name] = true
			raw, err := v.ReadVerified(name)
			if err != nil {
				return err
			}
			total += int64(len(raw))
			if total > c.Size {
				return errors.New("original ZIP exceeds recorded size")
			}
			if n, err := output.Write(raw); err != nil {
				return err
			} else if n != len(raw) {
				return io.ErrShortWrite
			}
		}
		if total != c.Size {
			return errors.New("original ZIP size mismatch")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if archive.SHA256() != c.SHA256 {
		archive.Close()
		return nil, errors.New("original ZIP digest mismatch")
	}
	return archive, nil
}
