package investigation

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"unicode/utf8"
)

type iosBrowserComparison struct {
	OriginalRows int `json:"original_rows"`
	Matched      int `json:"matched_rows"`
	Missing      int `json:"original_rows_without_match"`
	Unexpected   int `json:"output_rows_without_match"`
	Invalid      int `json:"unverifiable_output_rows"`
}

type iosBrowserField struct {
	key     string
	integer bool
}

var iosBrowserProjectionFields = map[string][]iosBrowserField{
	"chrome_history":       {{"visit_id", true}, {"id", true}, {"url", false}, {"timestamp", true}},
	"chrome_favicon":       {{"url", false}, {"icon_url", false}},
	"firefox_history":      {{"id", true}, {"url", false}},
	"firefox_favicon":      {{"id", true}, {"history_id", true}, {"url", false}, {"history_url", false}},
	"safari_history":       {{"visit_id", true}, {"id", true}, {"url", false}, {"isodate", false}},
	"safari_browser_state": {{"tab_url", false}, {"last_viewed_timestamp", false}},
}

func iosBrowserProjectionDigest(module string, raw json.RawMessage) (string, bool) {
	fields := iosBrowserProjectionFields[module]
	var event map[string]json.RawMessage
	if len(fields) == 0 || !utf8.Valid(raw) || !evidenceJSONUnambiguous(raw) || json.Unmarshal(raw, &event) != nil {
		return "", false
	}
	digest := sha256.New()
	for _, field := range fields {
		if field.integer {
			var value *int64
			if json.Unmarshal(event[field.key], &value) != nil || value == nil {
				return "", false
			}
			writeIOSBrowserInteger(digest, *value)
		} else {
			var value *string
			if json.Unmarshal(event[field.key], &value) != nil || value == nil || !writeIOSBrowserText(digest, *value) {
				return "", false
			}
		}
	}
	if module == "safari_browser_state" {
		var session []struct {
			URL *string `json:"entry_url"`
		}
		if json.Unmarshal(event["session_data"], &session) != nil || session == nil || len(session) > 64 {
			return "", false
		}
		writeIOSBrowserInteger(digest, int64(len(session)))
		for _, entry := range session {
			if entry.URL == nil || !writeIOSBrowserText(digest, *entry.URL) {
				return "", false
			}
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), true
}

func writeIOSBrowserInteger(digest hash.Hash, value int64) {
	var encoded [9]byte
	encoded[0] = 'i'
	binary.BigEndian.PutUint64(encoded[1:], uint64(value))
	digest.Write(encoded[:])
}

func writeIOSBrowserText(digest hash.Hash, value string) bool {
	if len(value) > 8192 {
		return false
	}
	var prefix [5]byte
	prefix[0] = 's'
	binary.BigEndian.PutUint32(prefix[1:], uint32(len(value)))
	digest.Write(prefix[:])
	digest.Write([]byte(value))
	return true
}

// Compare projected records as multisets. Multiple source records can have
// identical URL pairs, including one favicon represented by several bitmaps.
func compareIOSBrowserRows(module string, keys []string, rows []json.RawMessage) iosBrowserComparison {
	counts := make(map[string]int, len(keys))
	for _, key := range keys {
		counts[key]++
	}
	comparison := iosBrowserComparison{OriginalRows: len(keys)}
	for _, row := range rows {
		key, ok := iosBrowserProjectionDigest(module, row)
		if !ok {
			comparison.Invalid++
		} else if counts[key] == 0 {
			comparison.Unexpected++
		} else {
			counts[key]--
			comparison.Matched++
		}
	}
	comparison.Missing = comparison.OriginalRows - comparison.Matched
	return comparison
}
