package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureEvents(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ kind, subject, status string }{{"session", "fixture", "STARTED"}, {"analysis", "ioc.*", "COMPLETED"}, {"analysis", "yara", "BLOCKED"}, {"session", "fixture", "INCONCLUSIVE"}} {
		if err = log.Append(row.kind, row.subject, row.status); err != nil {
			t.Fatal(err)
		}
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseRejectsIncompleteOrAmbiguousAuditChains(t *testing.T) {
	raw := fixtureEvents(t)
	events, err := Parse(raw)
	if err != nil || len(events) != 4 {
		t.Fatal(len(events), err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	variants := [][]byte{nil, []byte("\n"), raw[:len(raw)-30], append(append([]byte{}, lines[1]...), '\n'), bytes.Replace(raw, []byte(`"sequence":1`), []byte(`"sequence":1,"sequence":1`), 1), bytes.Replace(raw, []byte(`"kind":"session"`), []byte(`"kind":"modified"`), 1)}
	swapped := bytes.Join([][]byte{lines[1], lines[0], lines[2], lines[3]}, []byte("\n"))
	variants = append(variants, swapped)
	for i, bad := range variants {
		if _, err = Parse(bad); err == nil {
			t.Fatalf("invalid audit variant %d accepted", i)
		}
	}
}

func TestQueryUsesLiteralFiltersAndExplicitCoverage(t *testing.T) {
	events, err := Parse(fixtureEvents(t))
	if err != nil {
		t.Fatal(err)
	}
	page, err := Query(events, Filter{Kind: "analysis", Limit: 1})
	if err != nil || page.Total != 4 || page.Matched != 2 || len(page.Events) != 1 || !page.HasMore || page.Events[0].Subject != "ioc.*" {
		t.Fatal(page, err)
	}
	page, err = Query(events, Filter{Kind: "analysis", Offset: 1, Limit: 1})
	if err != nil || page.HasMore || page.Events[0].Subject != "yara" {
		t.Fatal(page, err)
	}
	page, err = Query(events, Filter{Text: ".*"})
	if err != nil || page.Matched != 1 || page.Events[0].Subject != "ioc.*" {
		t.Fatal("query interpreted regular expression", page, err)
	}
	page, err = Query(events, Filter{Kind: "analysis", Status: "COMPLETED", Text: "IOC"})
	if err != nil || page.Matched != 1 {
		t.Fatal(page, err)
	}
	page, err = Query(events, Filter{Text: "no results"})
	if err != nil || page.Events == nil || page.Matched != 0 {
		t.Fatal(page, err)
	}
	for _, filter := range []Filter{{Offset: -1}, {Offset: 20001}, {Limit: 201}, {Text: string(bytes.Repeat([]byte{'x'}, 257))}} {
		if _, err = Query(events, filter); err == nil {
			t.Fatal("invalid query budget accepted", filter.Offset, filter.Limit)
		}
	}
}

func TestMandatoryAuditBudgetDoesNotDropPriorEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err = log.Append("session", "fixture", "STARTED"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log.bytes = 4 << 20
	if err = log.Append("analysis", "fixture", "COMPLETED"); err == nil {
		t.Fatal("full mandatory audit silently accepted an event")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("retention budget dropped prior events", err)
	}
	if _, err = Parse(after); err != nil {
		t.Fatal(err)
	}
}

func FuzzAuditStream(f *testing.F) {
	event := Event{Sequence: 1, At: time.Unix(1, 0).UTC(), Kind: "session", Subject: "fixture", Status: "STARTED"}
	event.Hash = eventHash(event)
	valid, _ := json.Marshal(event)
	f.Add(valid)
	f.Add([]byte(`{"sequence":1}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4<<20 {
			return
		}
		events, err := Parse(data)
		if err != nil {
			return
		}
		page, err := Query(events, Filter{Limit: 1})
		if err != nil || len(page.Events) > 1 || page.Total != len(events) {
			t.Fatal("invalid accepted audit query")
		}
	})
}
