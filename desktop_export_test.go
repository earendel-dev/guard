//go:build desktop

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func TestConfirmCaseExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "case 50%.zip")
	for _, tc := range []struct{ selected, answer string }{
		{"", ""}, {path, "No"}, {path, ""}, {path, "Yes"},
	} {
		called := false
		got, err := confirmCaseExport(t.Context(), "ru", "export", "guard-case.zip", "fixture-case",
			func(context.Context, runtime.SaveDialogOptions) (string, error) { return tc.selected, nil },
			func(_ context.Context, opts runtime.MessageDialogOptions) (string, error) {
				called = true
				if opts.Type != runtime.QuestionDialog || opts.DefaultButton != "No" || !strings.Contains(opts.Message, "fixture-case") || !strings.Contains(opts.Message, "case 50%") || !strings.Contains(opts.Message, dialogText("ru", "caseExportContents")) {
					t.Fatalf("confirmation lacks destination, case, or contents: %+v", opts)
				}
				return tc.answer, nil
			})
		if err != nil || called != (tc.selected != "") || (got != "") != (tc.answer == "Yes") || (got != "" && filepath.Base(got) != filepath.Base(path)) {
			t.Fatalf("wrong confirmation result %q, %v", got, err)
		}
	}
}

func TestCaseExportMessageKeepsPathLiteral(t *testing.T) {
	path := "owner%data\nexample.zip"
	message := caseExportMessage("en", "fixture", path, true)
	if !strings.Contains(message, `owner%%data\nexample.zip`) {
		t.Fatalf("GTK message did not preserve the literal destination: %s", message)
	}
}
