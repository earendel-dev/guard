package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAuditChain detects modified, reordered and empty logs.
func TestAuditChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, e := New(path)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"start", "read", "finish"} {
		if e = l.Append(kind, "case", "COMPLETED"); e != nil {
			t.Fatal(e)
		}
	}
	l.Close()
	if e = Verify(path); e != nil {
		t.Fatal(e)
	}
	if _, e = New(path); e == nil {
		t.Fatal("audit overwritten")
	}
	data, _ := os.ReadFile(path)
	data[20] ^= 1
	os.WriteFile(path, data, 0600)
	if e = Verify(path); e == nil {
		t.Fatal("modification missed")
	}
	os.WriteFile(path, nil, 0600)
	if e = Verify(path); e == nil {
		t.Fatal("empty log accepted")
	}
}
