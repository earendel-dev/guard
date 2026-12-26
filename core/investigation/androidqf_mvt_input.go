package investigation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

const androidQFMVTInputArtifact = "androidqf.mvt-input.json"

// androidQFMVTInput covers the reviewed metadata and nested-data readers.
// The log directory is added as a group if the worker has room for it.
func androidQFMVTInput(name string) bool {
	base := path.Base(name)
	switch base {
	case "packages.json", "getprop.txt", "ps.txt", "processes.txt", "files.json", "mounts.json", "root_binaries.json", "acquisition.json", "adb_host_key.pub":
		return true
	}
	return strings.HasSuffix(base, "bugreport.zip") || strings.HasSuffix(base, "backup.ab") ||
		strings.HasPrefix(base, "settings_") && strings.HasSuffix(base, ".txt") || strings.Contains("/"+name, "/intrusion_logs/")
}

func prepareAndroidQFMVTInput(ctx context.Context, imported acquisition.Import, v *vault.Vault) (*process.EvidenceArchive, map[string]string, map[string]string, []byte, error) {
	inputs, hashes := map[string]string{}, map[string]string{}
	var included, excluded []acquisition.ImportedFile
	var logs []acquisition.ImportedFile
	exclusionReasons := map[string]string{}
	var total, logBytes int64
	for _, file := range imported.Files {
		if len(file.Chunks) > 0 {
			excluded = append(excluded, file)
			exclusionReasons[file.Path] = "MVT_FILE_SIZE_ENVELOPE"
			continue
		}
		if !androidQFMVTInput(file.Path) {
			if acquisition.AndroidQFLogPath(file.Path) {
				logs = append(logs, file)
				logBytes += file.Size
			} else {
				excluded = append(excluded, file)
			}
			continue
		}
		if path.Base(file.Path) == "files.json" {
			data, err := v.ReadVerified(file.Artifact)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if androidQFFileIndexExceedsMVT(data) {
				excluded = append(excluded, file)
				exclusionReasons[file.Path] = "MVT_FILE_RECORD_ENVELOPE"
				continue
			}
		}
		total += file.Size
		if total > 128<<20 {
			return nil, nil, nil, nil, errors.New("reviewed MVT input files exceed the isolated worker envelope; none were sampled")
		}
		included = append(included, file)
		inputs[file.Path], hashes[file.Path] = file.Artifact, file.SHA256
	}
	if total+logBytes <= 128<<20 {
		for _, file := range logs {
			included = append(included, file)
			inputs[file.Path], hashes[file.Path] = file.Artifact, file.SHA256
		}
	} else {
		excluded = append(excluded, logs...)
	}
	if len(included) == 0 {
		return nil, nil, nil, nil, errors.New("no files match the reviewed AndroidQF MVT input set")
	}
	archive, err := process.NewEvidenceArchive(ctx, func(output io.Writer) error {
		stream := tar.NewWriter(output)
		for _, file := range included {
			data, err := v.ReadVerified(file.Artifact)
			if err != nil {
				return err
			}
			if int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
				return errors.New("saved MVT input differs from the authenticated AndroidQF inventory")
			}
			if err := stream.WriteHeader(file.AndroidQFTarHeader()); err != nil {
				return err
			}
			if _, err := stream.Write(data); err != nil {
				return err
			}
		}
		return stream.Close()
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	data, err := json.Marshal(struct {
		Schema           int                        `json:"schema"`
		FullInventory    string                     `json:"full_inventory"`
		SnapshotSHA256   string                     `json:"snapshot_sha256"`
		Included         []acquisition.ImportedFile `json:"included"`
		Excluded         []acquisition.ImportedFile `json:"excluded"`
		ExclusionReasons map[string]string          `json:"exclusion_reasons,omitempty"`
	}{1, imported.InventoryArtifact(), archive.SHA256(), included, excluded, exclusionReasons})
	if err != nil {
		archive.Close()
		return nil, nil, nil, nil, err
	}
	return archive, inputs, hashes, data, nil
}

// AndroidQF exports either a JSON array or one entry per line. Keep the entire
// original when the MVT worker cannot account for all rows in a single run.
func androidQFFileIndexExceedsMVT(data []byte) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return false
	}
	if data[0] == '[' {
		decoder := json.NewDecoder(bytes.NewReader(data))
		if _, err := decoder.Token(); err != nil {
			return false
		}
		var row json.RawMessage
		for i := 0; decoder.More(); i++ {
			if err := decoder.Decode(&row); err != nil {
				return false
			}
			if i == modules.AndroidQFMaxRecords {
				return true
			}
		}
		return false
	}
	count := 0
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		count++
		if count > modules.AndroidQFMaxRecords {
			return true
		}
	}
	return false
}
