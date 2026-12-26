package investigation

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestSignatureWorkerFailureIsolatedWithoutDuplicateResults(t *testing.T) {
	inputs := []apkSignatureInput{{name: "a"}, {name: "b"}, {name: "c"}, {name: "d"}}
	runner := apkSignatureRunner{run: func(group []apkSignatureInput, index int) (apkSignatureBatch, error) {
		for _, file := range group {
			if file.name == "b" {
				return apkSignatureBatch{Rows: signatureRows(group, "FAILED", "ISOLATED_VERIFIER_FAILED"), Diagnostics: fmt.Sprint(index), ArchiveSHA256: "fixture"}, nil
			}
		}
		return apkSignatureBatch{Rows: signatureRows(group, "INVALID", "SIGNATURE_MISMATCH")}, nil
	}}
	batches, err := runner.verify(t.Context(), inputs)
	if err != nil || len(batches) != 3 || len(runner.attempts) != 2 || runner.next != 5 || runner.attempts[0].Diagnostics != "0" || runner.attempts[1].Diagnostics != "1" || batches[1].Diagnostics != "3" {
		t.Fatalf("retry attempt history not preserved: %v %+v %+v", err, batches, runner)
	}
	records := map[string]string{}
	for _, b := range batches {
		for _, r := range b.Rows {
			if _, found := records[r.Artifact]; found {
				t.Fatal("duplicate artifact")
			}
			records[r.Artifact] = r.Status
		}
	}
	if len(records) != 4 || records["b"] != "FAILED" || records["a"] != "INVALID" || records["c"] != "INVALID" || records["d"] != "INVALID" {
		t.Fatal(records)
	}
}

func TestSignatureWorkerRecoveryBoundedAndCancellable(t *testing.T) {
	inputs := make([]apkSignatureInput, 64)
	for i := range inputs {
		inputs[i].name = fmt.Sprint(i)
	}
	runner := apkSignatureRunner{run: func(group []apkSignatureInput, index int) (apkSignatureBatch, error) {
		return apkSignatureBatch{Rows: signatureRows(group, "FAILED", "ISOLATED_VERIFIER_FAILED"), Diagnostics: fmt.Sprint(index)}, nil
	}}
	batches, err := runner.verify(t.Context(), inputs)
	if err != nil || runner.next != 1+2*maxSignatureSplits || len(batches) != 1+maxSignatureSplits {
		t.Fatalf("unbounded worker retries: %+v", runner)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	batches, err = runner.verify(ctx, inputs)
	if err != nil || len(batches) != 1 || len(batches[0].Rows) != 64 || batches[0].Rows[0].Status != "NOT_RUN" || runner.next != 1+2*maxSignatureSplits {
		t.Fatal("cancellation not honored")
	}
	failure := errors.New("preservation failure")
	runner = apkSignatureRunner{run: func([]apkSignatureInput, int) (apkSignatureBatch, error) { return apkSignatureBatch{}, failure }}
	if _, err = runner.verify(t.Context(), inputs); !errors.Is(err, failure) || runner.next != 1 {
		t.Fatal("preservation error retried or lost")
	}
}
