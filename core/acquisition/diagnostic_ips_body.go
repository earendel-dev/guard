package acquisition

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const diagnosticIPSBodyLimit = 1 << 20
const diagnosticIPSBodyBudget = 16 << 20

type DiagnosticIPSBodyCoverage struct {
	Parsed  int `json:"parsed"`
	Missing int `json:"missing"`
	Invalid int `json:"invalid"`
	Unbound int `json:"unbound"`
	Limited int `json:"limited"`
	bytes   int64
}

// DiagnosticIPSBody records selected facts as reported by the crash record.
type DiagnosticIPSBody struct {
	State                string              `json:"state"`
	SHA256               string              `json:"sha256,omitempty"`
	Process              string              `json:"process,omitempty"`
	PID                  *uint32             `json:"pid,omitempty"`
	ParentProcess        string              `json:"parent_process,omitempty"`
	ParentPID            *uint32             `json:"parent_pid,omitempty"`
	CapturedAt           *time.Time          `json:"reported_capture_at,omitempty"`
	LaunchedAt           *time.Time          `json:"reported_launch_at,omitempty"`
	Exception            string              `json:"exception_type,omitempty"`
	Signal               string              `json:"signal,omitempty"`
	TerminationNamespace string              `json:"termination_namespace,omitempty"`
	TerminationCode      string              `json:"termination_code,omitempty"`
	Stack                *DiagnosticIPSStack `json:"faulting_stack,omitempty"`
}

func inspectDiagnosticIPSBody(input io.Reader, size int64, incident string, coverage *DiagnosticIPSBodyCoverage) (DiagnosticIPSBody, error) {
	if size < 0 {
		return DiagnosticIPSBody{}, errors.New("crash header exceeds archived member size")
	}
	if size > diagnosticIPSBodyLimit || size > diagnosticIPSBodyBudget-coverage.bytes {
		coverage.Limited++
		return DiagnosticIPSBody{State: "BODY_LIMIT"}, nil
	}
	raw := make([]byte, size)
	defer clear(raw)
	if _, err := io.ReadFull(input, raw); err != nil {
		return DiagnosticIPSBody{}, err
	}
	coverage.bytes += size
	result := parseDiagnosticIPSBody(raw, incident)
	switch result.State {
	case "PARSED":
		coverage.Parsed++
	case "MISSING_BODY":
		coverage.Missing++
	case "UNBOUND_INCIDENT":
		coverage.Unbound++
	default:
		coverage.Invalid++
	}
	return result, nil
}

func parseDiagnosticIPSBody(raw []byte, incident string) DiagnosticIPSBody {
	if len(bytes.TrimSpace(raw)) == 0 {
		return DiagnosticIPSBody{State: "MISSING_BODY"}
	}
	digest := sha256.Sum256(raw)
	invalid := DiagnosticIPSBody{State: "INVALID_BODY", SHA256: hex.EncodeToString(digest[:])}
	body, valid := diagnosticJSONObject(raw)
	if !valid {
		return invalid
	}
	var bodyIncident string
	if !diagnosticBodyText(body["incident"], &bodyIncident) || bodyIncident == "" || !strings.EqualFold(incident, bodyIncident) {
		return DiagnosticIPSBody{State: "UNBOUND_INCIDENT", SHA256: invalid.SHA256}
	}
	result := DiagnosticIPSBody{State: "PARSED", SHA256: invalid.SHA256}
	if !diagnosticBodyText(body["procName"], &result.Process) || !diagnosticBodyText(body["parentProc"], &result.ParentProcess) ||
		!diagnosticBodyPID(body["pid"], &result.PID) || !diagnosticBodyPID(body["parentPid"], &result.ParentPID) {
		return invalid
	}
	result.CapturedAt, valid = diagnosticBodyTime(body["captureTime"])
	if !valid {
		return invalid
	}
	result.LaunchedAt, valid = diagnosticBodyTime(body["procLaunch"])
	if !valid {
		return invalid
	}
	if raw := body["exception"]; raw != nil {
		exception, valid := diagnosticJSONObject(raw)
		if !valid || !diagnosticBodyText(exception["type"], &result.Exception) || !diagnosticBodyText(exception["signal"], &result.Signal) {
			return invalid
		}
	}
	if raw := body["termination"]; raw != nil {
		termination, valid := diagnosticJSONObject(raw)
		if !valid || !diagnosticBodyText(termination["namespace"], &result.TerminationNamespace) {
			return invalid
		}
		if code := termination["code"]; code != nil {
			value := string(code)
			_, signed := strconv.ParseInt(value, 10, 64)
			_, unsigned := strconv.ParseUint(value, 10, 64)
			if signed != nil && unsigned != nil {
				return invalid
			}
			result.TerminationCode = value
		}
	}
	if result.Process == "" && result.PID == nil && result.ParentProcess == "" && result.ParentPID == nil &&
		result.CapturedAt == nil && result.LaunchedAt == nil && result.Exception == "" && result.Signal == "" &&
		result.TerminationNamespace == "" && result.TerminationCode == "" {
		return invalid
	}
	result.Stack = diagnosticIPSStack(body)
	return result
}

func diagnosticBodyPID(raw json.RawMessage, value **uint32) bool {
	if raw == nil {
		return true
	}
	number, err := strconv.ParseUint(string(raw), 10, 32)
	if err != nil {
		return false
	}
	pid := uint32(number)
	*value = &pid
	return true
}

func diagnosticBodyText(raw json.RawMessage, value *string) bool {
	if raw == nil {
		return true
	}
	return raw[0] == '"' && json.Unmarshal(raw, value) == nil && len(*value) <= 256 && !strings.ContainsFunc(*value, unicode.IsControl)
}

func diagnosticBodyTime(raw json.RawMessage) (*time.Time, bool) {
	if raw == nil {
		return nil, true
	}
	var value string
	if !diagnosticBodyText(raw, &value) {
		return nil, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700"} {
		if at, err := time.Parse(layout, value); err == nil {
			utc := at.UTC()
			return &utc, true
		}
	}
	return nil, false
}
