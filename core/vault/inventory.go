package vault

import (
	"errors"
	"io"
	"os"
	"sort"
)

const maxInventoryEntries = MaxCaseEntries + 1
const MaxChunkedCaseBytes = int64(MaxCaseEntries) * BackupChunkSize

// readInventory stops at one unexpected entry instead of allocating an unbounded directory listing.
func readInventory(root string, expected int) ([]os.DirEntry, error) {
	if expected < 1 || expected > maxInventoryEntries {
		return nil, errors.New("case inventory count exceeds supported bounds")
	}
	entries, err := listInventory(root, expected)
	if err != nil {
		return nil, err
	}
	if len(entries) != expected {
		return nil, errors.New("case directory does not match complete inventory")
	}
	return entries, nil
}

func listInventory(root string, limit int) ([]os.DirEntry, error) {
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("case inventory count exceeds supported bounds")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}
