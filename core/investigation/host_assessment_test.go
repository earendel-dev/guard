package investigation

import (
	"context"
	"github.com/earendel-dev/guard/core/model"
	"testing"
)

func TestHostAssessmentPreservesCaseAndIntegrityLatch(t *testing.T) {
	s := New(Config{})
	r := &model.Report{CaseID: "unchanged"}
	s.latest = r
	s.casePath = "private-case"
	s.tamperBlocked = true
	s.progress = "RUNTIME_REVIEW_REQUIRED"
	observations, err := s.AssessHost(context.Background())
	if err != nil || observations["trust"] != "UNKNOWN" {
		t.Fatal(err)
	}
	if s.latest != r || s.casePath != "private-case" || !s.tamperBlocked || s.progress != "RUNTIME_REVIEW_REQUIRED" {
		t.Fatal("host observation changed evidence/trust")
	}
	s.running = true
	if _, err = s.AssessHost(context.Background()); err == nil {
		t.Fatal("overlapped active case")
	}
	s.running = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = s.AssessHost(ctx); err == nil {
		t.Fatal("cancelled host operation accepted")
	}
}
