package acquisition

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/vault"
)

const diagnosticExpansionLimit int64 = 512 << 20
const diagnosticMemberLimit = 8192

const DiagnosticInventorySchema = 2

type DiagnosticMember struct {
	Name string         `json:"name"`
	Kind string         `json:"kind"`
	Size int64          `json:"size"`
	IPS  *DiagnosticIPS `json:"ips,omitempty"`
}

type DiagnosticInventory struct {
	Schema       int                    `json:"schema"`
	SourceSHA256 string                 `json:"source_sha256"`
	Members      []DiagnosticMember     `json:"members"`
	Unsupported  int                    `json:"unsupported"`
	IPSCoverage  *DiagnosticIPSCoverage `json:"ips_coverage,omitempty"`
}

// InventoryDiagnosticArchive reads authenticated chunks of the captured original.
// It inventories member headers and reads supported crash fields without extracting files.
func InventoryDiagnosticArchive(ctx context.Context, v *vault.Vault, b vault.Backup) (DiagnosticInventory, error) {
	if !b.Complete || b.Size < 0 || b.Size > diagnosticExpansionLimit || b.Kind != vault.IOSDiagnosticArchive {
		return DiagnosticInventory{}, errors.New("inventory requires a complete iOS diagnostic archive of at most 512 MiB")
	}
	reader := &diagnosticChunks{ctx: ctx, vault: v, names: b.Chunks}
	defer func() { clear(reader.data) }()
	digest := sha256.New()
	result, err := readDiagnosticInventory(io.TeeReader(io.LimitReader(reader, b.Size+1), digest))
	if err == nil && (reader.consumed != b.Size || hex.EncodeToString(digest.Sum(nil)) != b.SHA256) {
		return DiagnosticInventory{}, errors.New("reconstructed diagnostic archive size or digest mismatch")
	}
	result.SourceSHA256 = b.SHA256
	return result, err
}

type diagnosticChunks struct {
	ctx      context.Context
	vault    *vault.Vault
	names    []string
	data     []byte
	pos      int
	consumed int64
}

func (r *diagnosticChunks) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if r.pos == len(r.data) {
		clear(r.data)
		if len(r.names) == 0 {
			return 0, io.EOF
		}
		data, err := r.vault.ReadVerified(r.names[0])
		if err != nil {
			return 0, err
		}
		r.data, r.pos, r.names = data, 0, r.names[1:]
	}
	n := copy(dst, r.data[r.pos:])
	r.pos += n
	r.consumed += int64(n)
	return n, nil
}

func readDiagnosticInventory(input io.Reader) (DiagnosticInventory, error) {
	result := DiagnosticInventory{Schema: DiagnosticInventorySchema, Members: []DiagnosticMember{}}
	compressed := bufio.NewReader(input)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return result, err
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: diagnosticExpansionLimit + 1}
	archive := tar.NewReader(bounded)
	seen := make(map[string]bool)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
		if len(result.Members) == diagnosticMemberLimit || header.Size < 0 || header.Size >= bounded.N {
			return result, errors.New("diagnostic archive expansion or member limit exceeded")
		}
		name := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
		if header.Typeflag == tar.TypeDir && (header.Name == "./" || header.Name == ".") && !seen["."] {
			seen["."] = true
			continue
		}
		if len(name) == 0 || len(name) > 1024 || !utf8.ValidString(name) || name == "." || name == ".." || path.IsAbs(name) || path.Clean(name) != name || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\:") || strings.ContainsFunc(name, unicode.IsControl) || seen[name] {
			return result, errors.New("unsafe or duplicate diagnostic archive member name")
		}
		seen[name] = true
		member := DiagnosticMember{Name: name, Size: header.Size, Kind: "UNSUPPORTED"}
		switch header.Typeflag {
		case tar.TypeReg:
			member.Kind = "FILE"
			if strings.EqualFold(path.Ext(name), ".ips") {
				if result.IPSCoverage == nil {
					result.IPSCoverage = &DiagnosticIPSCoverage{}
				}
				member.IPS, err = inspectDiagnosticIPS(archive, header.Size, result.IPSCoverage)
				if err != nil {
					return result, err
				}
			}
		case tar.TypeDir:
			member.Kind = "DIRECTORY"
		default:
			result.Unsupported++
		}
		result.Members = append(result.Members, member)
	}
	// Reading through EOF verifies the gzip footer and checks trailing tar padding.
	var padding [4096]byte
	for {
		n, err := bounded.Read(padding[:])
		for _, value := range padding[:n] {
			if value != 0 {
				return result, errors.New("unexpected diagnostic data after tar inventory")
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
	}
	if bounded.N == 0 {
		return result, errors.New("diagnostic archive expansion limit exceeded")
	}
	if _, err = compressed.Peek(1); err != io.EOF {
		return result, errors.New("unexpected compressed data after diagnostic archive")
	}
	if len(result.Members) == 0 {
		return result, errors.New("diagnostic archive has no inventory members")
	}
	return result, nil
}
