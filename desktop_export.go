//go:build desktop

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"unicode"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func (d *Desktop) chooseCaseExport(language, titleKey, filename string) func(string) (string, error) {
	return func(caseID string) (string, error) {
		return confirmCaseExport(d.ctx, language, titleKey, filename, caseID, runtime.SaveFileDialog, runtime.MessageDialog)
	}
}

func confirmCaseExport(ctx context.Context, language, titleKey, filename, caseID string, save func(context.Context, runtime.SaveDialogOptions) (string, error), confirm func(context.Context, runtime.MessageDialogOptions) (string, error)) (string, error) {
	title := dialogText(language, titleKey)
	path, err := save(ctx, runtime.SaveDialogOptions{Title: title, DefaultFilename: filename, Filters: []runtime.FileFilter{{DisplayName: dialogText(language, "encryptedCaseArchive"), Pattern: "*.zip"}}})
	if err != nil || path == "" {
		return "", err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	path = filepath.Join(parent, filepath.Base(absolute))
	selected, err := os.Stat(parent)
	if err != nil {
		return "", err
	}
	message := caseExportMessage(language, caseID, path, goruntime.GOOS == "linux")
	answer, err := confirm(ctx, runtime.MessageDialogOptions{Type: runtime.QuestionDialog, Title: title, Message: message, DefaultButton: "No", CancelButton: "No"})
	if err != nil || answer != "Yes" {
		return "", err
	}
	current, err := os.Lstat(parent)
	if err != nil || !os.SameFile(selected, current) {
		return "", errors.New("export destination directory changed during confirmation")
	}
	return path, nil
}

func caseExportMessage(language, caseID, destination string, gtk bool) string {
	if strings.ContainsFunc(destination, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		destination = strconv.QuoteToGraphic(destination)
	}
	message := dialogText(language, "reportCase") + "\n" + caseID + "\n\n" +
		dialogText(language, "caseExportDestination") + "\n" + destination + "\n\n" +
		dialogText(language, "caseExportContents")
	if gtk {
		// Wails passes this argument to GTK's printf-style constructor.
		message = strings.ReplaceAll(message, "%", "%%")
	}
	return message
}
