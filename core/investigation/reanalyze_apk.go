package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/storage"
	"github.com/earendel-dev/guard/core/vault"
	"sort"
)

// replayAPKs binds every historical code input to the verified source inventory.
// Artifact names are remapped to the immutable copies already preserved above.
func replayAPKs(ctx context.Context, v *vault.Vault, r *model.Report, mapping map[string]string) (*apkCapture, error) {
	inventory, ok := mapping["apk.inventory.json"]
	if !ok {
		return nil, nil
	}
	capture, err := readAPKCapture(v, inventory)
	if err != nil {
		return nil, err
	}
	originals := map[string]apkFile{}
	children := map[string]map[string]apkFile{}
	rawCount, dexCount := 0, 0
	var rawBytes, dexBytes int64
	for _, file := range capture.Files {
		if _, exists := originals[file.Artifact]; exists || file.Size < 0 || file.DEXPartial && (file.Parent != "" || capture.PreservationComplete == nil || capture.Complete) || file.Large == nil && file.Size > 32<<20 ||
			file.Large != nil && (capture.Schema != apkCaptureSchema || file.Parent != "" || file.Size <= 32<<20 || int64(file.Size) > vault.MaxChunkedCaseBytes) {
			return nil, errors.New("invalid or duplicate historical APK/DEX entry")
		}
		originals[file.Artifact] = file
		if file.Parent == "" {
			rawBytes += int64(file.Size)
			rawCount++
		} else {
			dexBytes += int64(file.Size)
			dexCount++
			if children[file.Parent] == nil {
				children[file.Parent] = map[string]apkFile{}
			}
			if _, exists := children[file.Parent][file.Member]; exists {
				return nil, errors.New("duplicate historical DEX member claim")
			}
			children[file.Parent][file.Member] = file
		}
	}
	if capture.PreservationComplete != nil && capture.Complete && !capture.preservedAllAPKs() {
		return nil, errors.New("contradictory historical APK preservation scope")
	}
	if rawCount > maxAPKFiles || dexCount > maxDEXFiles || capture.Schema == legacyAPKCaptureSchema && (rawBytes > 192<<20 || dexBytes > 64<<20) {
		return nil, errors.New("historical APK/DEX inventory exceeds profile bounds")
	}
	if capture.Schema == apkCaptureSchema && (capture.Complete || capture.PreservationComplete != nil) {
		for name, original := range originals {
			if _, exists := children[name]; original.Parent == "" && !exists {
				children[name] = nil
			}
		}
	}
	// Retry partial derivations against the authenticated parent bytes. Keep the
	// historical child claims intact and write new siblings only in this derivative.
	var recovered []apkFile
	resolved := map[string]bool{}
	for _, original := range capture.Files {
		parent := original.Artifact
		if original.Parent != "" {
			continue
		}
		expected, present := children[parent]
		if !present {
			continue
		}
		delete(children, parent)
		dexBudget := acquisition.APKDEXBudget{Bytes: acquisition.MaxAPKDEXBytes, Members: maxDEXFiles}
		var actual map[string][]byte
		if original.Large == nil {
			data, readErr := v.ReadVerified(mapping[parent])
			if readErr != nil {
				return nil, readErr
			}
			actual, err = dexBudget.ExtractAvailable(ctx, data)
		} else {
			reader := acquisition.NewSealedChunkReader(ctx, v, mappedAPKChunks(original.Large.Chunks, mapping), original.Large.TransportBytes)
			actual, err = dexBudget.ExtractAvailableReader(ctx, reader, int64(original.Size))
			reader.Close()
		}
		if !original.DEXPartial && (len(actual) != len(expected) || err != nil && (capture.Complete || capture.PreservationComplete != nil)) {
			return nil, errors.New("historical DEX member inventory does not match parent APK")
		}
		for member, claim := range expected {
			bytes, ok := actual[member]
			digest := sha256.Sum256(bytes)
			if !ok || len(bytes) != claim.Size || hex.EncodeToString(digest[:]) != claim.SHA256 {
				return nil, errors.New("historical DEX bytes do not match parent APK")
			}
		}
		if !original.DEXPartial {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var missing []string
		for member := range actual {
			if _, ok := expected[member]; !ok {
				missing = append(missing, member)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			available, spaceErr := storage.AvailableBytes(v.Root)
			if spaceErr != nil || available < apkFinalizationReserve+acquisition.MaxAPKDEXBytes || len(missing) > maxDEXFiles-dexCount-len(recovered) {
				continue
			}
		}
		for _, member := range missing {
			data := actual[member]
			name := fmt.Sprintf("replay.dex.%04d.dex", len(recovered))
			if putErr := v.Put(name, data); putErr != nil {
				return nil, putErr
			}
			recovered = append(recovered, apkFile{Artifact: name, Parent: mapping[parent], Member: member, Package: original.Package, Size: len(data), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
		}
		if err == nil {
			resolved[parent] = true
		}
	}
	if len(children) > 0 {
		return nil, errors.New("historical DEX parent is not an original APK")
	}
	entries := map[string]vault.Entry{}
	for _, entry := range v.Entries {
		entries[entry.Name] = entry
	}
	seen := map[string]bool{}
	for i := range capture.Files {
		file := &capture.Files[i]
		name := mapping[file.Artifact]
		entry, ok := entries[name]
		if !ok || seen[name] {
			return nil, errors.New("historical APK reference does not match preserved source")
		}
		if file.Large != nil {
			if err := replayLargeAPK(ctx, v, file, entry, entries, mapping, seen); err != nil {
				return nil, err
			}
		} else if entry.Size != file.Size || entry.SHA256 != file.SHA256 {
			return nil, errors.New("historical APK reference does not match preserved source")
		} else if file.TransportSHA256 != "" {
			diagnostic := mapping[file.Diagnostics]
			diagnosticEntry, ok := entries[diagnostic]
			if !ok || diagnosticEntry.Size > 1024 {
				return nil, errors.New("historical APK transport footer missing or oversized")
			}
			payload, err := v.ReadVerified(name)
			if err != nil {
				return nil, err
			}
			footer, err := v.ReadVerified(diagnostic)
			if err != nil {
				return nil, err
			}
			combined := sha256.New()
			combined.Write(payload)
			combined.Write(footer)
			if !validDDCapture(payload, footer) || hex.EncodeToString(combined.Sum(nil)) != file.TransportSHA256 {
				return nil, errors.New("historical APK transport reconstruction mismatch")
			}
			file.Diagnostics = diagnostic
		}
		seen[name] = true
		if resolved[file.Artifact] {
			file.DEXPartial = false
		}
		file.Artifact = name
		if file.Parent != "" {
			parent := mapping[file.Parent]
			if _, ok := entries[parent]; !ok {
				return nil, errors.New("historical DEX parent missing")
			}
			file.Parent = parent
		}
	}
	capture.Files = append(capture.Files, recovered...)
	dexCount += len(recovered)
	if len(resolved) > 0 && capture.preservedAllAPKs() {
		capture.Complete = true
		for _, f := range capture.Files {
			if f.DEXPartial {
				capture.Complete = false
				break
			}
		}
	}
	raw, err := json.Marshal(capture)
	if err != nil {
		return nil, err
	}
	if err = v.Put("apk.inventory.json", raw); err != nil {
		return nil, err
	}
	status := "COMPLETED"
	if !capture.preservedAllAPKs() {
		status = "PARTIAL"
	}
	r.Checks = append(r.Checks, model.Check{ID: "apk-acquisition", Status: status,
		Reason:   fmt.Sprintf("Offline replay checked %d preserved APKs and %d eligible DEX files. %d additional DEX files were derived from preserved originals.", rawCount, dexCount, len(recovered)),
		Artifact: "apk.inventory.json", ArtifactSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Tool: "guard-offline"})
	appendAPKDEXScope(r, &capture, raw)
	return &capture, nil
}

func mappedAPKChunks(chunks []string, mapping map[string]string) []string {
	names := make([]string, len(chunks))
	for i, name := range chunks {
		names[i] = mapping[name]
	}
	return names
}

func replayLargeAPK(ctx context.Context, v *vault.Vault, file *apkFile, entry vault.Entry, entries map[string]vault.Entry, mapping map[string]string, seen map[string]bool) error {
	large := file.Large
	if entry.Size > 2<<20 || entry.SHA256 != large.ReceiptSHA256 || large.TransportBytes <= int64(file.Size) ||
		large.TransportBytes-int64(file.Size) > 1024 || int64(len(large.Chunks)) != (large.TransportBytes+vault.BackupChunkSize-1)/vault.BackupChunkSize {
		return errors.New("invalid historical large APK receipt or chunk count")
	}
	raw, err := v.ReadVerified(entry.Name)
	if err != nil {
		return err
	}
	var receipt largeAPKReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != 1 || !receipt.Complete || receipt.PayloadBytes != int64(file.Size) ||
		receipt.PayloadSHA256 != file.SHA256 || receipt.TransportBytes != large.TransportBytes || receipt.TransportSHA != file.TransportSHA256 ||
		receipt.Package != file.Package || receipt.Path != file.Source || receipt.InitialBytes <= 32<<20 || receipt.InitialBytes > int64(file.Size) {
		return errors.New("historical large APK receipt disagrees with its inventory")
	}
	receipt.Chunks = mappedAPKChunks(large.Chunks, mapping)
	for i, name := range receipt.Chunks {
		chunk, present := entries[name]
		if !present || entry.Name == name || seen[name] || int64(chunk.Size) != min(vault.BackupChunkSize, large.TransportBytes-int64(i)*vault.BackupChunkSize) {
			return errors.New("invalid historical large APK chunk mapping")
		}
		seen[name] = true
	}
	receipt.TransportBytes, receipt.PayloadBytes = 0, 0
	receipt.TransportSHA, receipt.PayloadSHA256 = "", ""
	if err := accountLargeAPK(ctx, v, &receipt); err != nil {
		return err
	}
	if receipt.TransportBytes != large.TransportBytes || receipt.PayloadBytes != int64(file.Size) ||
		receipt.TransportSHA != file.TransportSHA256 || receipt.PayloadSHA256 != file.SHA256 {
		return errors.New("historical large APK exact reassembly failed")
	}
	large.Chunks = receipt.Chunks
	return nil
}

func readAPKCapture(v *vault.Vault, artifact string) (apkCapture, error) {
	var capture apkCapture
	for _, entry := range v.Entries {
		if entry.Name != artifact {
			continue
		}
		if entry.Size > 8<<20 {
			break
		}
		raw, err := v.ReadVerified(artifact)
		if err != nil {
			return capture, err
		}
		if json.Unmarshal(raw, &capture) == nil && (capture.Schema == legacyAPKCaptureSchema || capture.Schema == apkCaptureSchema) &&
			len(capture.Files) <= maxAPKFiles+maxDEXFiles {
			return capture, nil
		}
		break
	}
	return capture, errors.New("invalid historical APK inventory")
}
