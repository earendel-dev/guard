package acquisition

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"
)

func TestAPKDEXDerivationBounds(t *testing.T) {
	makeAPK := func(names []string, data []byte) []byte {
		var output bytes.Buffer
		writer := zip.NewWriter(&output)
		for _, name := range names {
			file, err := writer.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = file.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return output.Bytes()
	}
	dex := []byte("dex\n035\x00synthetic")
	result, err := APKDEX(t.Context(), makeAPK([]string{"classes.dex", "classes2.dex", "../escape.dex"}, dex))
	if err != nil || len(result) != 2 || !bytes.Equal(result["classes.dex"], dex) {
		t.Fatal(result, err)
	}
	for _, input := range [][]byte{makeAPK([]string{"classes.dex", "classes.dex"}, dex), makeAPK([]string{"classes.dex"}, []byte("bad")), makeAPK([]string{"classes.dex"}, bytes.Repeat([]byte("x"), 33<<20)), []byte("not a ZIP")} {
		if _, err := APKDEX(t.Context(), input); err == nil {
			t.Fatal("invalid or over-budget DEX accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := APKDEX(ctx, makeAPK([]string{"classes.dex"}, dex)); err == nil {
		t.Fatal("cancelled derivation accepted")
	}
	badDEX := []byte("invalid-format")
	budget := APKDEXBudget{Bytes: uint64(len(badDEX) + len(dex)), Members: 2}
	if _, err := budget.Extract(t.Context(), makeAPK([]string{"classes.dex"}, badDEX)); err == nil {
		t.Fatal("malformed DEX accepted within the shared budget")
	}
	if budget.Bytes != uint64(len(dex)) || budget.Members != 1 {
		t.Fatalf("failed decompression was omitted from the shared budget: %+v", budget)
	}
	if _, err := budget.Extract(t.Context(), makeAPK([]string{"classes.dex"}, dex)); err != nil {
		t.Fatal(err)
	}
	if _, err := budget.Extract(t.Context(), makeAPK([]string{"classes.dex"}, dex)); err == nil {
		t.Fatal("second archive bypassed the shared budget")
	}
}

func TestAPKDEXAvailableRetainsVerifiedSiblings(t *testing.T) {
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	bad := []byte("malformed DEX fixture")
	good := []byte("dex\n035\x00independently expected DEX bytes")
	for _, member := range []struct {
		name string
		data []byte
	}{{"classes.dex", bad}, {"classes2.dex", good}} {
		file, err := writer.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	budget := APKDEXBudget{Bytes: uint64(len(bad) + len(good)), Members: 2}
	files, err := budget.ExtractAvailable(t.Context(), archive.Bytes())
	if err == nil || len(files) != 1 || !bytes.Equal(files["classes2.dex"], good) {
		t.Fatalf("verified sibling not retained with partial coverage: %v %v", files, err)
	}
	if budget.Bytes != 0 || budget.Members != 0 {
		t.Fatalf("failed member bypassed the session budget: %+v", budget)
	}
	if files, err := APKDEX(t.Context(), archive.Bytes()); err == nil || len(files) != 0 {
		t.Fatal("strict derivation accepted a partial archive")
	}
}

func TestAPKDEXAvailableSkipsIneligibleMembersWithinBudget(t *testing.T) {
	good := []byte("dex\n035\x00test")
	for _, tt := range []struct {
		name      string
		firstSize int
		members   int
	}{
		{"too large for remaining bytes", 2 * len(good), 2},
		{"one remaining member", len(good), 1},
		{"per-file ceiling", (32 << 20) + 1, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			for i, name := range []string{"classes.dex", "classes2.dex"} {
				f, err := w.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.Write(good); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					if _, err = f.Write(make([]byte, tt.firstSize-len(good))); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			budget := APKDEXBudget{Bytes: uint64(len(good)), Members: tt.members}
			if tt.firstSize > 32<<20 {
				budget.Bytes = MaxAPKDEXBytes
			}
			before := budget
			files, err := budget.ExtractAvailable(t.Context(), buf.Bytes())
			want := "classes2.dex"
			if tt.members == 1 {
				want = "classes.dex"
			}
			if err == nil || len(files) != 1 || !bytes.Equal(files[want], good) || budget.Bytes != before.Bytes-uint64(len(good)) || budget.Members != before.Members-1 {
				t.Fatalf("bounded extraction lost the available member: %v %+v, %d files", err, budget, len(files))
			}
			if files, err := before.Extract(t.Context(), buf.Bytes()); err == nil || len(files) != 0 {
				t.Fatal("strict mode accepted a partial derivation")
			}
		})
	}
}

func TestAPKDEXRequiresCRCWhenDeclaredZero(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	member := []byte("dex\n035\x00checksum")
	f, err := w.CreateRaw(&zip.FileHeader{Name: "classes.dex", Method: zip.Store, CompressedSize64: uint64(len(member)), UncompressedSize64: uint64(len(member)), CRC32: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(member); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if files, err := APKDEX(t.Context(), b.Bytes()); err == nil || len(files) > 0 {
		t.Fatal("accepted a DEX with an incorrect zero CRC")
	}
}

func TestLargeMultidexCeiling(t *testing.T) {
	if MaxAPKDEXBytes != 256<<20 {
		t.Fatal("unexpected DEX budget")
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, name := range []string{"classes.dex", "classes2.dex", "classes3.dex", "classes4.dex", "classes5.dex"} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		block := make([]byte, 1<<20)
		copy(block, []byte("dex\n035\x00"))
		for range 26 {
			if _, err = f.Write(block); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	budget := APKDEXBudget{Bytes: MaxAPKDEXBytes, Members: 128}
	files, err := budget.ExtractAvailableReader(t.Context(), bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil || len(files) != 5 || budget.Bytes != 126<<20 {
		t.Fatal(len(files), err)
	}
}
