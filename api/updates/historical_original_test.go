package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// A historical original whose admission and dispatch tuple both carry a
// tagged triple (about 56 KB of JSON) decodes; the cap still holds.
func TestHistoricalJSONCap(t *testing.T) {
	triple := func(kid string) []sigverify.Sig {
		return []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: kid, Sig: make([]byte, 64)},
			{Alg: sigverify.AlgMLDSA87, KeyID: kid, Sig: make([]byte, 4627)},
			{Alg: sigverify.AlgSLHDSASHA2192, KeyID: kid, Sig: make([]byte, 16224)}}
	}
	blob := BoardDispatchBlob{URL: "https://x.invalid/b", SHA256: strings.Repeat("a", 64), Size: 1}
	h := HistoricalOriginal{Schema: "s", Dispatch: BoardDispatchTuple{BoardID: "b", Selector: blob, SelectorSignature: blob, Signature: make([]byte, 64), Signatures: triple("k")},
		DTBSignature: blob, Archive: blob, ArchiveSignature: blob, Evidence: blob, EvidenceSignature: blob, AdmissionSignature: make([]byte, 64), Signatures: triple("k")}
	j := mustJSON(t, &h)
	if len(j) <= 32<<10 || len(j) > MaxHistoricalOriginalJSON {
		t.Fatalf("fixture is %d bytes", len(j))
	}
	var got HistoricalOriginal
	if err := json.Unmarshal([]byte(j), &got); err != nil || len(got.Signatures) != 3 || len(got.Dispatch.Signatures) != 3 {
		t.Fatalf("triples refused: %v", err)
	}
	// Padding with whitespace keeps the JSON valid: only the cap refuses it.
	padded := j[:len(j)-1] + strings.Repeat(" ", MaxHistoricalOriginalJSON-len(j)) + "}"
	if err := json.Unmarshal([]byte(padded), &got); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	padded = j[:len(j)-1] + strings.Repeat(" ", MaxHistoricalOriginalJSON-len(j)+1) + "}"
	if err := got.UnmarshalJSON([]byte(padded)); err == nil || err.Error() != "historical envelope too large" {
		t.Fatalf("over the cap: %v", err)
	}
}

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
