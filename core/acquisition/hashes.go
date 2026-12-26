package acquisition

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/earendel-dev/guard/core/vault"
)

// verifySourceHashes verifies available upstream plaintext records without treating them as signatures.
func verifySourceHashes(imported *Import, v *vault.Vault) error {
	imported.SourceIntegrity = "NOT_AVAILABLE"
	if imported.Format == FormatIOSBackup || imported.Format == FormatIOSFilesystem {
		return nil
	}
	files := map[string]ImportedFile{}
	hashFiles := []ImportedFile{}
	for _, file := range imported.Files {
		files[file.Path] = file
		if path.Base(file.Path) == "hashes.csv" {
			hashFiles = append(hashFiles, file)
		}
	}
	if len(hashFiles) == 0 {
		return nil
	}
	imported.SourceIntegrity = "FAILED"
	seen := map[string]bool{}
	partial := false
	for _, file := range hashFiles {
		if file.Size > 2<<20 {
			return errors.New("upstream hash inventory exceeds profile")
		}
		data, err := v.Read(file.Artifact)
		if err != nil {
			return err
		}
		reader := csv.NewReader(strings.NewReader(string(data)))
		reader.FieldsPerRecord = 2
		dir := path.Dir(file.Path)
		stockRoot, err := androidQF183HashRoot(v, files[path.Join(dir, "acquisition.json")])
		if err != nil {
			return err
		}
		for count := 0; ; count++ {
			if count > 4096 {
				return errors.New("upstream hash inventory exceeds file budget")
			}
			row, err := reader.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return errors.New("malformed upstream hash inventory")
			}
			if len(row[1]) != 64 || strings.ToLower(row[1]) != row[1] {
				return errors.New("invalid upstream hash record")
			}
			expected, err := hex.DecodeString(row[1])
			if err != nil {
				return errors.New("invalid upstream SHA256")
			}
			name, stockPath, err := resolveSourceHashPath(files, dir, stockRoot, row[0])
			if err != nil {
				return err
			}
			actual, ok := files[name]
			if !ok || seen[name] {
				return errors.New("upstream hash mismatch, missing file or duplicate record")
			}
			seen[name] = true
			if path.Base(name) == "hashes.csv" {
				empty := sha256.Sum256(nil)
				if !stockPath || name != file.Path || !bytes.Equal(expected, empty[:]) {
					return errors.New("invalid upstream hash inventory self-record")
				}
				partial = true
			} else if actual.SHA256 != row[1] {
				if !stockPath || name != path.Join(dir, "command.log") {
					return errors.New("upstream hash mismatch")
				}
				if err := verifyAndroidQFLogPrefix(v, actual, expected); err != nil {
					return err
				}
				partial = true
			}
		}
	}
	imported.SourceIntegrity = "VERIFIED_HASH_RECORDS"
	if partial || len(seen) != len(files)-len(hashFiles) {
		imported.SourceIntegrity = "PARTIAL_HASH_COVERAGE"
	}
	return nil
}

var absoluteAndroidQFWindows = regexp.MustCompile(`^[A-Za-z]:/`)

// Stock 1.8.3 uses the selected output path in manifest rows. This path is
// only a label for members under the preserved acquisition.json directory.
func androidQF183HashRoot(v *vault.Vault, file ImportedFile) (string, error) {
	if file.Artifact == "" || file.Size > 1<<20 {
		return "", nil
	}
	data, err := v.Read(file.Artifact)
	if err != nil {
		return "", err
	}
	var source struct {
		Version string `json:"androidqf_version"`
		Root    string `json:"storage_path"`
	}
	if json.Unmarshal(data, &source) != nil || source.Version != "1.8.3" {
		return "", nil
	}
	root := strings.ReplaceAll(source.Root, `\`, "/")
	root = strings.TrimSuffix(root, "/")
	if root == "." || root == "" || len(root) > 1024 || path.Clean(root) != root ||
		(!strings.HasPrefix(root, "/") && !absoluteAndroidQFWindows.MatchString(root) && !ValidRelativePath(root)) ||
		strings.ContainsAny(root, "\x00\r\n") {
		return "", nil
	}
	return root + "/", nil
}

func resolveSourceHashPath(files map[string]ImportedFile, dir, stockRoot, record string) (string, bool, error) {
	normalized := strings.ReplaceAll(record, `\`, "/")
	if stockRoot != "" && strings.HasPrefix(normalized, stockRoot) {
		name := strings.TrimPrefix(normalized, stockRoot)
		if !ValidRelativePath(name) {
			return "", false, errors.New("invalid AndroidQF hash path under declared output root")
		}
		mapped := path.Join(dir, name)
		if _, exists := files[record]; exists && mapped != record {
			return "", false, errors.New("ambiguous AndroidQF hash path")
		}
		return mapped, true, nil
	}
	if !ValidRelativePath(record) {
		return "", false, errors.New("invalid upstream hash record")
	}
	prefixed := path.Join(dir, record)
	_, direct := files[record]
	_, relative := files[prefixed]
	if direct && relative && record != prefixed {
		return "", false, errors.New("ambiguous upstream hash path")
	}
	if !direct && relative {
		record = prefixed
	}
	return record, false, nil
}

// Stock 1.8.3 appends to its open log after hashing it. A matching complete-line
// prefix agrees with the collector's hash claim for those bytes.
func verifyAndroidQFLogPrefix(v *vault.Vault, file ImportedFile, expected []byte) error {
	if file.Size > 1<<20 {
		return errors.New("AndroidQF command log prefix exceeds profile")
	}
	data, err := v.Read(file.Artifact)
	if err != nil {
		return err
	}
	hash := sha256.New()
	var digest [32]byte
	for len(data) > 0 {
		index := bytes.IndexByte(data, '\n')
		if index < 0 {
			break
		}
		hash.Write(data[:index+1])
		data = data[index+1:]
		if bytes.Equal(hash.Sum(digest[:0]), expected) {
			return nil
		}
	}
	return errors.New("AndroidQF command log has no verified line prefix")
}
