package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Parse authenticates the complete canonical chain before any row is returned to a viewer.
// A signed case inventory is still required to authenticate the stream's final length and identity.
func Parse(data []byte) ([]Event, error) {
	if len(data) == 0 || len(data) > 4<<20 {
		return nil, errors.New("audit stream empty or exceeds 4 MiB")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	events := []Event{}
	previous := ""
	for scanner.Scan() {
		if len(events) >= 20000 {
			return nil, errors.New("audit event count exceeds supported bounds")
		}
		var event Event
		decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&event); err != nil {
			return nil, err
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return nil, errors.New("trailing audit event data")
		}
		canonical, _ := json.Marshal(event)
		if !bytes.Equal(scanner.Bytes(), canonical) || event.Sequence != len(events)+1 || event.Previous != previous || event.Hash != eventHash(event) || event.At.IsZero() || len(event.Kind) == 0 || len(event.Kind) > 128 || len(event.Subject) > 1024 || len(event.Status) == 0 || len(event.Status) > 128 {
			return nil, errors.New("audit integrity failure")
		}
		events = append(events, event)
		previous = event.Hash
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, errors.New("empty audit log")
	}
	return events, nil
}

// Filter supports literal text matching only; there is no regex, command or evidence execution path.
type Filter struct {
	Text   string `json:"text"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"`
}
type Page struct {
	Events  []Event `json:"events"`
	Total   int     `json:"total"`
	Matched int     `json:"matched"`
	Offset  int     `json:"offset"`
	HasMore bool    `json:"has_more"`
}

func Query(events []Event, filter Filter) (Page, error) {
	page := Page{Events: []Event{}, Total: len(events), Offset: filter.Offset}
	if len(filter.Text) > 256 || len(filter.Kind) > 128 || len(filter.Status) > 128 || filter.Offset < 0 || filter.Offset > 20000 || filter.Limit < 0 || filter.Limit > 200 {
		return page, errors.New("invalid audit filter or page bounds")
	}
	if filter.Limit == 0 {
		filter.Limit = 100
	}
	needle := strings.ToLower(filter.Text)
	for _, event := range events {
		if filter.Kind != "" && event.Kind != filter.Kind || filter.Status != "" && event.Status != filter.Status {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(event.Kind+" "+event.Subject+" "+event.Status), needle) {
			continue
		}
		if page.Matched >= filter.Offset && len(page.Events) < filter.Limit {
			page.Events = append(page.Events, event)
		}
		page.Matched++
	}
	page.HasMore = filter.Offset+len(page.Events) < page.Matched
	return page, nil
}
