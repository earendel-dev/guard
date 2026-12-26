package workers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestMatchesDigestAcceptsOnlyReviewedLineEndings(t *testing.T) {
	for _, name := range []string{"ioc", "yara-x"} {
		source, err := Source(name)
		if err != nil {
			t.Fatal(err)
		}
		lf := bytes.ReplaceAll(source, []byte("\r\n"), []byte("\n"))
		crlf := bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
		for _, reviewed := range [][]byte{source, lf, crlf} {
			sum := sha256.Sum256(reviewed)
			if !MatchesDigest(name, hex.EncodeToString(sum[:])) {
				t.Fatalf("%s rejected reviewed bytes", name)
			}
		}
		changed := sha256.Sum256(append(lf, '\n'))
		if MatchesDigest(name, hex.EncodeToString(changed[:])) || MatchesDigest(name, "invalid") {
			t.Fatalf("%s accepted a different worker", name)
		}
	}
}
