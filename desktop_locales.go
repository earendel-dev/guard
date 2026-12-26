//go:build desktop

package main

import (
	"embed"
	"encoding/json"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed ui/src/locales/*.json
var dialogLocales embed.FS

func importArchiveDialog(language, titleKey, filterKey string) runtime.OpenDialogOptions {
	return runtime.OpenDialogOptions{
		Title:   dialogText(language, titleKey),
		Filters: []runtime.FileFilter{{DisplayName: dialogText(language, filterKey), Pattern: "*.zip"}},
	}
}

// dialogText uses only bundled UI strings, including native chooser labels.
func dialogText(language, key string) string {
	switch language {
	case "en", "zh", "ru", "fa":
	default:
		language = "en"
	}
	for _, lang := range []string{language, "en"} {
		data, err := dialogLocales.ReadFile("ui/src/locales/" + lang + ".json")
		if err != nil {
			continue
		}
		var labels map[string]string
		if json.Unmarshal(data, &labels) == nil && labels[key] != "" {
			return labels[key]
		}
	}
	return key
}
