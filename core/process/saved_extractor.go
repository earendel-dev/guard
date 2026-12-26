package process

import (
	"context"
	"encoding/json"
	"errors"
	"io"
)

type ImageRegion struct {
	Name      string `json:"name"`
	Signature string `json:"signature"`
}

// ExtractDiskFiles reads files from admitted regions in an authenticated
// image. The caller frames and encrypts the output as it arrives.
func ExtractDiskFiles(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, regions []ImageRegion, maxFiles int, consume func(io.Reader) error) error {
	if input == nil || !input.IsTree() || len(regions) != input.treeFiles || maxFiles < 1 || maxFiles > 24576 || consume == nil {
		return errors.New("invalid isolated filesystem extraction request")
	}
	request, err := json.Marshal(struct {
		Regions  []ImageRegion `json:"regions"`
		MaxFiles int           `json:"max_files"`
	}{Regions: regions, MaxFiles: maxFiles})
	if err != nil {
		return err
	}
	return streamExtractor(func(out io.Writer) error {
		return runImageExtractor(ctx, c, python, pythonHash, runtime, input, request, out)
	}, consume)
}

// UnlockIOSBackup streams only recognized logical backup members from the
// pinned decryptor. Credentials travel through a private stdin pipe.
func UnlockIOSBackup(ctx context.Context, c SandboxConfig, python, pythonHash string, runtime PythonRuntime, input *EvidenceArchive, root string, password []byte, consume func(io.Reader) error) error {
	if input == nil || !input.IsTree() || consume == nil || len(password) == 0 || len(password) > 1024 {
		return errors.New("invalid saved backup unlock request")
	}
	request, err := json.Marshal(struct {
		Root     string `json:"root"`
		Password []byte `json:"password"`
	}{Root: root, Password: password})
	if err != nil {
		return err
	}
	defer clear(request)
	return streamExtractor(func(out io.Writer) error {
		return runIOSBackupUnlock(ctx, c, python, pythonHash, runtime, input, request, out)
	}, consume)
}

func streamExtractor(run func(io.Writer) error, consume func(io.Reader) error) error {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(writer)
		writer.CloseWithError(err)
		done <- err
	}()
	err := consume(reader)
	if err == nil {
		// Drain tar block padding and wait for an authenticated exit. No
		// subsequent bytes or successful partial stream can be ignored.
		var padding [512]byte
		tail := 0
		for n, readErr := reader.Read(padding[:]); ; n, readErr = reader.Read(padding[:]) {
			tail += n
			if tail > 10240 {
				err = errors.New("extractor archive has excessive trailing data")
				break
			}
			if n > 0 {
				for _, b := range padding[:n] {
					if b != 0 {
						err = errors.New("unexpected bytes after extractor archive")
						break
					}
				}
			}
			if err != nil || readErr != nil {
				if err == nil && readErr != io.EOF {
					err = readErr
				}
				break
			}
		}
	}
	reader.Close()
	return errors.Join(err, <-done)
}
