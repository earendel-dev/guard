package process

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
)

//go:embed apksigner.sha256
var signerFiles string

// APKSignerManifestDigest identifies the runtime recorded in saved reports.
// Reading a report is portable even when the host cannot run the Linux verifier.
func APKSignerManifestDigest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(signerFiles)))
}
