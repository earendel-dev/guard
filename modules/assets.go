// Package workers embeds approved first-party analyzer identities for managed enrollment.
package workers

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
)

//go:embed android_posture/analyze.py ioc/analyze.py mvt_offline/analyze.py yara_x/analyze.py apk_signatures/analyze.py
var scripts embed.FS

func Digest(name string) (string, error) {
	data, err := Source(name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// MatchesDigest accepts the exact bundled worker and its uniform LF and CRLF
// forms. Callers still verify the on-disk file against its configured digest.
func MatchesDigest(name, digest string) bool {
	data, err := Source(name)
	if err != nil || len(digest) != sha256.Size*2 {
		return false
	}
	want, err := hex.DecodeString(digest)
	if err != nil {
		return false
	}
	raw := sha256.Sum256(data)
	if bytes.Equal(raw[:], want) {
		return true
	}
	lf := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	canonical := sha256.Sum256(lf)
	crlf := sha256.Sum256(bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n")))
	return bytes.Equal(canonical[:], want) || bytes.Equal(crlf[:], want)
}

// Source returns an independent copy of an embedded first-party analyzer.
func Source(name string) ([]byte, error) {
	file, ok := map[string]string{"posture": "android_posture/analyze.py", "ioc": "ioc/analyze.py", "mvt": "mvt_offline/analyze.py", "yara-x": "yara_x/analyze.py", "apk-signatures": "apk_signatures/analyze.py"}[name]
	if !ok {
		return nil, errors.New("unknown first-party analyzer")
	}
	return scripts.ReadFile(file)
}
