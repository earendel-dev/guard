package investigation

import (
	"encoding/json"
	"testing"
)

func TestEvidenceJSONRejectsLossyUnicodeDecoding(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"literal replacement rune", `{"value":"�"}`, true},
		{"escaped replacement rune", `{"value":"\ufffd"}`, true},
		{"valid escaped supplementary character", `{"value":"\ud83d\ude00"}`, true},
		{"literal escape text", `{"value":"\\ud800"}`, true},
		{"lone high surrogate", `{"value":"\ud800"}`, false},
		{"lone low surrogate", `{"value":"\udfff"}`, false},
		{"high surrogate followed by normal character", `{"value":"\ud800\u0061"}`, false},
		{"surrogate followed by escaped backslash", `{"value":"\ud800\\udc00"}`, false},
		{"malformed escaped pair", `{"value":"\ud800\udcxx"}`, false},
		{"malformed byte", `{"value":"` + string([]byte{0xff}) + `"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceJSONUnambiguous([]byte(tc.body)); got != tc.valid {
				t.Fatalf("wrong Unicode validation: %t", got)
			}
		})
	}
}

func TestBrowserProjectionDoesNotConflateInvalidAndOriginalURLs(t *testing.T) {
	const real = `{"id":1,"url":"https://fixture.invalid/\ufffd"}`
	const malformed = `{"id":1,"url":"https://fixture.invalid/\ud800"}`
	key, ok := iosBrowserProjectionDigest("firefox_history", json.RawMessage(real))
	if !ok {
		t.Fatal("a literal replacement character is valid original evidence")
	}
	comparison := compareIOSBrowserRows("firefox_history", []string{key}, []json.RawMessage{json.RawMessage(malformed)})
	if comparison.Matched != 0 || comparison.Invalid != 1 || comparison.Missing != 1 {
		t.Fatalf("a malformed URL was accepted as the original: %+v", comparison)
	}
}
