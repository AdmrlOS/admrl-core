package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestActualHistoricalAdmissionEnvelope(t *testing.T) {
	root := os.Getenv("HISTORICAL_INTEGRATION_INPUT")
	if root == "" {
		t.Skip("actual signed Python importer output required")
	}
	raw, e := os.ReadFile(filepath.Join(root, "historical.json"))
	if e != nil {
		t.Fatal(e)
	}
	var h HistoricalOriginal
	if e = json.Unmarshal(raw, &h); e != nil {
		t.Fatal(e)
	}
	p, e := os.ReadFile(filepath.Join(root, "application.pub.b64"))
	if e != nil {
		t.Fatal(e)
	}
	pub, e := base64.StdEncoding.DecodeString(string(p))
	if e != nil {
		t.Fatal(e)
	}
	keys := map[string]ed25519.PublicKey{h.AdmissionKeyID: pub}
	if e = h.Verify(keys); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*HistoricalOriginal){func(x *HistoricalOriginal) { x.Archive.Size++ }, func(x *HistoricalOriginal) { x.Compatible = "other,board" }, func(x *HistoricalOriginal) { x.SelectorPath = "admrl-dtb.path" }, func(x *HistoricalOriginal) { x.Evidence.SHA256 = x.Archive.SHA256 }, func(x *HistoricalOriginal) { x.AdmissionSignature[0] ^= 1 }} {
		x := h.Clone()
		mutate(x)
		if x.Verify(keys) == nil {
			t.Fatal("unsigned evidence mutation accepted")
		}
	}
	// Network coordinates excluded deliberately; consumers verify cryptographic
	// admission/hash and backend validates immutable configured store coordinates.
	cp := h.Clone()
	cp.Archive.URL = "https://another.invalid/blob"
	if !bytes.Equal(cp.AdmissionStatement(), h.AdmissionStatement()) {
		t.Fatal("URL changed signed bytes")
	}
	for _, v := range [][]byte{append([]byte(`{"unknown":1,`), raw[1:]...), bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1), bytes.Replace(raw, []byte(`"size":`), []byte(`"key":"injected","size":`), 1)} {
		var x HistoricalOriginal
		if json.Unmarshal(v, &x) == nil {
			t.Fatal("unclosed historical JSON accepted")
		}
	}
}
