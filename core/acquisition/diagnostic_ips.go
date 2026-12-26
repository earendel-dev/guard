package acquisition

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const diagnosticIPSHeaderLimit = 8 << 10
const diagnosticIPSReportLimit = 1024

type DiagnosticIPSCoverage struct {
	Files       int                       `json:"files"`
	Parsed      int                       `json:"parsed"`
	Unsupported int                       `json:"unsupported"`
	Invalid     int                       `json:"invalid"`
	Limited     int                       `json:"limited"`
	Body        DiagnosticIPSBodyCoverage `json:"body"`
}

// DiagnosticIPS records metadata as reported by the captured file.
type DiagnosticIPS struct {
	State        string             `json:"state"`
	HeaderSHA256 string             `json:"header_sha256,omitempty"`
	Process      string             `json:"process,omitempty"`
	BundleID     string             `json:"bundle_id,omitempty"`
	BuildVersion string             `json:"build_version,omitempty"`
	IncidentID   string             `json:"incident_id,omitempty"`
	Timestamp    string             `json:"source_timestamp,omitempty"`
	Body         *DiagnosticIPSBody `json:"body,omitempty"`
}

func inspectDiagnosticIPS(input io.Reader, size int64, coverage *DiagnosticIPSCoverage) (*DiagnosticIPS, error) {
	coverage.Files++
	if coverage.Files > diagnosticIPSReportLimit {
		coverage.Limited++
		return &DiagnosticIPS{State: "REPORT_LIMIT"}, nil
	}
	reader := bufio.NewReaderSize(input, diagnosticIPSHeaderLimit+1)
	header, err := reader.ReadSlice('\n')
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if errors.Is(err, bufio.ErrBufferFull) || len(header) > diagnosticIPSHeaderLimit {
		coverage.Limited++
		return &DiagnosticIPS{State: "HEADER_LIMIT"}, nil
	}
	if errors.Is(err, io.EOF) {
		coverage.Invalid++
		return &DiagnosticIPS{State: "INCOMPLETE_HEADER"}, nil
	}
	result := parseDiagnosticIPS(header)
	switch result.State {
	case "PARSED":
		coverage.Parsed++
		body, err := inspectDiagnosticIPSBody(reader, size-int64(len(header)), result.IncidentID, &coverage.Body)
		if err != nil {
			return nil, err
		}
		result.Body = &body
	case "UNSUPPORTED_TYPE":
		coverage.Unsupported++
	default:
		coverage.Invalid++
	}
	return &result, nil
}

func parseDiagnosticIPS(header []byte) DiagnosticIPS {
	digest := sha256.Sum256(header)
	invalid := DiagnosticIPS{State: "INVALID_HEADER", HeaderSHA256: hex.EncodeToString(digest[:])}
	object, valid := diagnosticJSONObject(header)
	if !valid {
		return invalid
	}
	var kind string
	result := DiagnosticIPS{State: "PARSED", HeaderSHA256: invalid.HeaderSHA256}
	fields := map[string]*string{
		"bug_type": &kind, "name": &result.Process, "bundleID": &result.BundleID,
		"build_version": &result.BuildVersion, "incident_id": &result.IncidentID, "timestamp": &result.Timestamp,
	}
	for key, target := range fields {
		if field := object[key]; field != nil && (json.Unmarshal(field, target) != nil || len(*target) > 256 || strings.ContainsFunc(*target, unicode.IsControl)) {
			return invalid
		}
	}
	if kind == "" {
		return invalid
	}
	if kind != "309" {
		return DiagnosticIPS{State: "UNSUPPORTED_TYPE", HeaderSHA256: invalid.HeaderSHA256}
	}
	if strings.TrimSpace(result.IncidentID) == "" || strings.TrimSpace(result.Timestamp) == "" {
		return invalid
	}
	return result
}

func diagnosticJSONObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	result := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || result[key] != nil {
			return nil, false
		}
		var field json.RawMessage
		if decoder.Decode(&field) != nil {
			return nil, false
		}
		result[key] = field
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	_, err = decoder.Token()
	return result, err == io.EOF
}
