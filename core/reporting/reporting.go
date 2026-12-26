// Package reporting stores the structured report for a signed case.
package reporting

import (
	"encoding/json"
	"errors"

	"github.com/earendel-dev/guard/core/model"
)

type ArtifactWriter interface{ Put(string, []byte) error }

// WriteCase stores the complete report once so every UI language views the same record.
func WriteCase(target ArtifactWriter, report *model.Report) error {
	if report == nil {
		return errors.New("case report required")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if len(raw) > 32<<20 {
		return errors.New("structured report exceeds artifact budget")
	}
	return target.Put("report.json", raw)
}
