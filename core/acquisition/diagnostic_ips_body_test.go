package acquisition

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestDiagnosticIPSStackLimitsAndRejectsAmbiguousLinks(t *testing.T) {
	valid := `{"imageIndex":0,"imageOffset":31}`
	frames := `{"imageIndex":0,"imageIndex":1,"imageOffset":1},` + strings.Repeat(valid+",", diagnosticIPSFrameLimit) + valid
	data := `{"incident":"fixture","pid":1,"faultingThread":0,"threads":[{"frames":[` + frames +
		`]}],"usedImages":[{"size":32,"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}]}`
	result := parseDiagnosticIPSBody([]byte(data), "fixture")
	stack := result.Stack
	if result.State != "PARSED" || stack == nil || stack.State != "PARTIAL" || stack.Total != diagnosticIPSFrameLimit+2 ||
		stack.Unresolved != 1 || stack.Omitted != 2 || len(stack.Frames) != diagnosticIPSFrameLimit-1 || stack.Frames[0].Index != 1 {
		t.Fatalf("incorrect bounded stack accounting: %+v", stack)
	}
	invalid := parseDiagnosticIPSBody([]byte(strings.Replace(data, `"faultingThread":0`, `"faultingThread":9`, 1)), "fixture")
	if invalid.State != "PARSED" || invalid.Stack == nil || invalid.Stack.State != "INVALID" || len(invalid.Stack.Frames) != 0 {
		t.Fatalf("invalid thread changed or fabricated crash context: %+v", invalid)
	}
	missing := parseDiagnosticIPSBody([]byte(`{"incident":"fixture","pid":1,"faultingThread":0}`), "fixture")
	if missing.Stack == nil || missing.Stack.State != "UNAVAILABLE" {
		t.Fatalf("missing frame data was not accounted for: %+v", missing)
	}
}

func TestDiagnosticIPSBodyRejectsAmbiguousFields(t *testing.T) {
	for _, input := range []string{
		`{"incident":"fixture","pid":1,"p\u0069d":2}`,
		`{"incident":"fixture","exception":{"type":"EXC_CRASH","type":"OTHER"}}`,
		`{"incident":"fixture","termination":{"code":"99"}}`,
		`{"incident":"fixture","termination":{"code":18446744073709551616}}`,
		`{"incident":"fixture","pid":-1}`,
		`{"incident":"fixture","pid":null}`,
		`{"incident":"fixture","procName":"escaped\tcontrol"}`,
		`{"incident":"fixture","captureTime":"2026-12-04T01:01:01"}`,
		`{"incident":"fixture","pid":2}{}`,
		`{"incident":"fixture"}`,
	} {
		body := parseDiagnosticIPSBody([]byte(input), "fixture")
		if body.State != "INVALID_BODY" || body.SHA256 == "" || body.PID != nil {
			t.Fatalf("invalid crash context accepted for %q: %+v", input, body)
		}
	}
}

func TestDiagnosticIPSBodyLimitsAndTruncation(t *testing.T) {
	for _, fixture := range []struct {
		size, consumed int64
	}{
		{size: diagnosticIPSBodyLimit + 1},
		{size: 2, consumed: diagnosticIPSBodyBudget - 1},
	} {
		input := strings.NewReader("unread")
		coverage := DiagnosticIPSBodyCoverage{bytes: fixture.consumed}
		report, err := inspectDiagnosticIPSBody(input, fixture.size, "fixture", &coverage)
		if err != nil || report.State != "BODY_LIMIT" || coverage.Limited != 1 || input.Len() != 6 {
			t.Fatalf("oversized body was scanned or lost: %+v, %+v (%v)", report, coverage, err)
		}
	}
	input := strings.NewReader("short")
	if _, err := inspectDiagnosticIPSBody(input, 6, "fixture", &DiagnosticIPSBodyCoverage{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated archived bytes did not block the inventory", err)
	}
}
