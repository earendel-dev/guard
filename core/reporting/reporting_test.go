package reporting

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/vault"
)

func TestReportStoredOnceInSignedVault(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	v, err := vault.New(filepath.Join(root, "cases"), keys)
	if err != nil {
		t.Fatal(err)
	}
	device := "<script>preserve as source text</script>"
	r := &model.Report{Schema: 1, CaseID: v.ID, Device: map[string]string{"model": device}, Checks: []model.Check{{ID: "mvt", Status: "NOT_AVAILABLE", Reason: "missing"}}, HighRisk: true, Conclusion: "INCONCLUSIVE"}
	if err = WriteCase(v, r); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Finalize(); err != nil {
		t.Fatal(err)
	}
	opened, err := vault.Open(v.Root, filepath.Join(keys, v.ID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if len(opened.Entries) != 1 || opened.Entries[0].Name != "report.json" {
		t.Fatalf("unexpected report inventory: %+v", opened.Entries)
	}
	raw, err := opened.ReadVerified("report.json")
	if err != nil {
		t.Fatal(err)
	}
	var saved model.Report
	if err = json.Unmarshal(raw, &saved); err != nil || saved.CaseID != v.ID || saved.Device["model"] != device || len(saved.Checks) != 1 || saved.Checks[0].Status != "NOT_AVAILABLE" || !saved.HighRisk || saved.Conclusion != "INCONCLUSIVE" {
		t.Fatalf("stored report differs from the case record: %v", err)
	}
}

type reportStorageError struct{ err error }

func (w reportStorageError) Put(string, []byte) error { return w.err }

func TestReportStorageErrorsAndBudget(t *testing.T) {
	storageErr := errors.New("injected storage failure")
	writer := reportStorageError{err: storageErr}
	if err := WriteCase(writer, &model.Report{}); !errors.Is(err, storageErr) {
		t.Fatalf("storage failure was hidden: %v", err)
	}
	large := &model.Report{Limitations: []string{strings.Repeat("<", 6<<20)}}
	if err := WriteCase(writer, large); err == nil || !strings.Contains(err.Error(), "artifact budget") {
		t.Fatalf("encoded report budget was not enforced: %v", err)
	}
}
