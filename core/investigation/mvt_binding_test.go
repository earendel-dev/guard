package investigation

import (
	"github.com/earendel-dev/guard/core/modules"
	"testing"
)

func TestMVTCertificateBinding(t *testing.T) {
	files := []modules.MVTAPKFile{{Artifact: "only"}, {Artifact: "multiple"}, {Artifact: "missing"}, {Artifact: "partial"}}
	s := modules.IOCSigner{Artifact: "only", SHA256: "a", SHA1: "b", MD5: "c"}
	other := s
	other.Artifact = "multiple"
	alt := other
	alt.SHA256 = "d"
	a, m, i := bindMVTCertificates(files, []modules.IOCSigner{s, s, other, alt, {Artifact: "partial", SHA256: "p"}})
	if a != 1 || m != 1 || i != 1 {
		t.Fatal("incorrect signer counts", a, m, i)
	}
	if files[0].Certificate == nil || files[0].Certificate.SHA256 != "a" {
		t.Fatal("omitted leaf")
	}
	for _, f := range files[1:] {
		if f.Certificate != nil {
			t.Fatal("ambiguous or missing leaf assigned", f.Artifact)
		}
	}
}
