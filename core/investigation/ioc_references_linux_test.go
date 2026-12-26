//go:build linux && amd64

package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/database"
	"github.com/earendel-dev/guard/core/integrity"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestAndroidQFReferenceBoundary(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		t.Skip("Linux sandbox required")
	}
	py, err := filepath.EvalSymlinks("/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string {
		d, e := integrity.Digest(s)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	bundle := json.RawMessage(`{"type":"bundle","objects":[{"type":"indicator","id":"path","pattern":"[file:name = 'example.apk']"},{"type":"indicator","id":"recipient","pattern":"[email-addr:value = 'someone@domain.example']"}]}`)
	c := Config{Python: py, PythonSHA256: digest(py), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: digest("/usr/bin/bwrap"), PrlimitSHA256: digest("/usr/bin/prlimit")}, IOC: syntheticIOCWithBundle(t, t.TempDir(), bundle)}
	v, e := vault.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	log, e := v.NewAuditLog()
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	var files []acquisition.ImportedFile
	for path, content := range map[string]string{"files/files.json": `[{"path":"/system/app/example.apk"}]`, "logcat/logcat.txt": `{"recipient":"someone@domain.example"}`, "ignored.txt": "someone@domain.example"} {
		name := fmt.Sprintf("original-%d.dat", len(files))
		if err = v.Put(name, []byte(content)); err != nil {
			t.Fatal(err)
		}
		files = append(files, acquisition.ImportedFile{Path: path, Status: "PRESERVED", Artifact: name, Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))})
	}
	files = append(files, acquisition.ImportedFile{Path: "oversize/files.json", Status: "PRESERVED", Size: 13 << 20})
	r := &model.Report{}
	if err = checkAndroidQFReferences(t.Context(), c, r, v, log, files); err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 1 || r.Checks[0].Status != "PARTIAL" || r.Checks[0].References == nil || r.Checks[0].References.Matches != 2 || r.Checks[0].References.Skipped != 1 || len(r.Findings) != 2 {
		t.Fatalf("scope %+v", r.Checks)
	}
	for _, hit := range r.Findings {
		if _, e := v.ReadVerified(hit.Artifact); e != nil {
			t.Fatal("lost original citation", hit.Artifact)
		}
	}
	inputs, _ := androidQFReferenceInputs(files)
	inputs[0].SHA256 = ""
	if err = compareAndroidReferences(t.Context(), c, r, v, log, database.VerifiedIOC{}, inputs, 0); err == nil {
		t.Fatal("unbound source accepted")
	}
}
