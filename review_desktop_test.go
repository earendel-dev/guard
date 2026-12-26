//go:build desktop

package main

import (
	"reflect"
	"testing"
)

func TestReviewBinding(t *testing.T) {
	t.Setenv("GUARD_REVIEW_ONLY", "1")
	b := desktopBinding(&Desktop{})
	typ := reflect.TypeOf(b)
	if typ.NumMethod() != 1 || typ.Method(0).Name != "Open" {
		t.Fatal("reviewer exposes privileged operations")
	}
	if _, err := b.(*ReportViewer).Open("fa"); err == nil {
		t.Fatal("missing profile")
	}
}
