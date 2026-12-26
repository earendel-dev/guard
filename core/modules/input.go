package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// inputRequest is the complete worker input surface; evidence remains string/JSON data.
type inputRequest struct {
	Signers              []IOCSigner       `json:"apk_signers,omitempty"`
	SignersComplete      bool              `json:"apk_signers_complete,omitempty"`
	APKFiles             []MVTAPKFile      `json:"apk_files,omitempty"`
	Schema               int               `json:"schema"`
	Artifacts            map[string]string `json:"artifacts"`
	Bundle               json.RawMessage   `json:"bundle,omitempty"`
	FileHashes           map[string]string `json:"file_hashes,omitempty"`
	ArtifactHashes       map[string]string `json:"artifact_hashes,omitempty"`
	Now                  string            `json:"now,omitempty"`
	Mode                 string            `json:"mode,omitempty"`
	Inputs               map[string]string `json:"inputs,omitempty"`
	EvidenceTree         bool              `json:"evidence_tree,omitempty"`
	ArchiveSHA256        string            `json:"archive_sha256,omitempty"`
	IOSDecryptionReceipt bool              `json:"ios_decryption_receipt,omitempty"`
}

// stringCost counts JSON bytes before encoding so escaped evidence cannot inflate Core memory.
// The IPC encoder deliberately disables HTML escaping; no output is used as active HTML.
func stringCost(value string, remaining int) (int, error) {
	cost := 2
	for i := 0; i < len(value); {
		c := value[i]
		size := 1
		increment := 1
		if c < utf8.RuneSelf {
			switch c {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				increment = 2
			default:
				if c < 32 {
					increment = 6
				}
			}
		} else {
			r, n := utf8.DecodeRuneInString(value[i:])
			size = n
			increment = n
			if r == utf8.RuneError && n == 1 || r == '\u2028' || r == '\u2029' {
				increment = 6
			}
		}
		cost += increment
		if cost > remaining {
			return 0, errors.New("module input exceeds encoded byte budget")
		}
		i += size
	}
	if cost > remaining {
		return 0, errors.New("module input exceeds encoded byte budget")
	}
	return cost, nil
}

// encodeInput refuses oversized string maps before json.Encoder can allocate an expanded buffer.
func encodeInput(request inputRequest, limit int) ([]byte, error) {
	if limit < 1024 || limit > 24<<20 || len(request.Now) > 64 || len(request.Mode) > 32 || len(request.ArchiveSHA256) > 64 {
		return nil, errors.New("invalid module input budget")
	}
	remaining := limit - 1024 - len(request.Bundle)
	if remaining < 0 {
		return nil, errors.New("module bundle exceeds input budget")
	}
	for _, values := range []map[string]string{request.Artifacts, request.ArtifactHashes, request.FileHashes, request.Inputs} {
		for key, value := range values {
			for _, text := range []string{key, value} {
				cost, e := stringCost(text, remaining)
				if e != nil {
					return nil, e
				}
				remaining -= cost
			}
			remaining -= 2
			if remaining < 0 {
				return nil, errors.New("module input exceeds encoded byte budget")
			}
		}
	}
	if len(request.Signers) > 65536 {
		return nil, errors.New("signer inventory exceeds input budget")
	}
	for _, row := range request.Signers {
		for _, text := range []string{row.Artifact, row.SHA256, row.SHA1, row.MD5} {
			n, err := stringCost(text, remaining)
			if err != nil {
				return nil, err
			}
			remaining -= n
		}
		remaining -= 44
		if remaining < 0 {
			return nil, errors.New("signer inventory exceeds encoded input budget")
		}
	}
	if len(request.APKFiles) > MVTAPKDigestEntries {
		return nil, errors.New("MVT APK metadata inventory exceeds input budget")
	}
	for _, file := range request.APKFiles {
		if file.Certificate != nil {
			remaining -= 192
		} // fixed-size certificate hashes and JSON labels
		for _, value := range []string{file.Package, file.Artifact, file.SHA256} {
			cost, err := stringCost(value, remaining)
			if err != nil {
				return nil, err
			}
			remaining -= cost
		}
		remaining -= 35 // JSON field names, punctuation and the array separator.
		if remaining < 0 {
			return nil, errors.New("MVT APK metadata exceeds encoded input budget")
		}
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if e := encoder.Encode(request); e != nil {
		return nil, e
	}
	if buffer.Len() > limit {
		return nil, errors.New("module input exceeds encoded byte budget")
	}
	return buffer.Bytes(), nil
}
