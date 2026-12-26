//go:build desktop

package main

import (
	"fmt"
	"github.com/earendel-dev/guard/core/model"
	"os"
)

// ReportViewer is a separate Wails binding. It cannot acquire, export,
// update, delete, reanalyze or initiate contact with an outside service.
type ReportViewer struct{ desktop *Desktop }

func (v *ReportViewer) Open(language string) (*model.Report, error) {
	d := v.desktop
	if d.service == nil || d.service.State()["integrity_blocked"] == true {
		return nil, fmt.Errorf("review unavailable")
	}
	id, err := d.OpenSavedCase(language)
	if err != nil {
		return nil, fmt.Errorf("review failed")
	}
	if id == "" {
		return nil, nil
	}
	state := d.service.State()
	r, ok := state["report"].(*model.Report)
	if !ok || r == nil || r.CaseID != id || state["integrity_blocked"] == true {
		return nil, fmt.Errorf("report unavailable")
	}
	return r, nil
}

func desktopBinding(d *Desktop) any {
	if os.Getenv("GUARD_REVIEW_ONLY") != "" {
		return &ReportViewer{desktop: d}
	}
	return d
}
