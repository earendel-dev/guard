package modules

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEscapedInputBudget rejects amplification before producing a worker request.
func TestEscapedInputBudget(t *testing.T) {
	for _, text := range []string{strings.Repeat("x", 5000), strings.Repeat("\x00", 1000), strings.Repeat("\xff", 1000)} {
		if _, e := encodeInput(inputRequest{Schema: 1, Artifacts: map[string]string{"log": text}}, 2048); e == nil {
			t.Fatal("oversized encoded evidence accepted")
		}
	}
	request := inputRequest{Schema: 1, Artifacts: map[string]string{"log": "<script>&\x00\n\"\u2028\xff"}}
	data, e := encodeInput(request, 2048)
	if e != nil {
		t.Fatal(e)
	}
	if len(data) > 2048 || !json.Valid(data) {
		t.Fatal("invalid IPC encoding")
	}
}

// FuzzInputBudget exercises quotes, control characters, invalid UTF-8 and Unicode separators.
func FuzzInputBudget(f *testing.F) {
	f.Add("plain")
	f.Add("\x00\xff\u2028<>&\"\\")
	f.Fuzz(func(t *testing.T, value string) {
		data, e := encodeInput(inputRequest{Schema: 1, Artifacts: map[string]string{"artifact": value}}, 4096)
		if e == nil && (len(data) > 4096 || !json.Valid(data)) {
			t.Fatal("worker boundary escaped its byte budget")
		}
	})
}
