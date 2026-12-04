package updates

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

var testSigs = []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "k", Sig: []byte{1}}, {Alg: sigverify.AlgMLDSA87, KeyID: "k", Sig: []byte{2}}}

// Every signed type carries Signatures under its new CBOR key only when set,
// and round-trips it through CBOR and JSON.
func TestSignaturesFields(t *testing.T) {
	blob := BoardDispatchBlob{URL: "https://x.invalid/b", SHA256: strings.Repeat("a", 64), Size: 1}
	cases := []struct {
		name string
		key  int
		set  func(sigs []sigverify.Sig) any // returns a pointer to the value
	}{
		{"BoardArtifact", 14, func(s []sigverify.Sig) any {
			a := vectorArtifact()
			a.Signature = make([]byte, 64)
			a.Signatures = s
			return &a
		}},
		{"BoardDispatchTuple", 15, func(s []sigverify.Sig) any {
			return &BoardDispatchTuple{BoardID: "b", Selector: blob, SelectorSignature: blob, Signature: make([]byte, 64), Signatures: s}
		}},
		{"HistoricalOriginal", 15, func(s []sigverify.Sig) any {
			return &HistoricalOriginal{Schema: "s", DTBSignature: blob, Archive: blob, ArchiveSignature: blob, Evidence: blob, EvidenceSignature: blob, AdmissionSignature: make([]byte, 64), Signatures: s}
		}},
		{"MigrationGrant", 8, func(s []sigverify.Sig) any {
			g := vectorGrant()
			g.Signature = make([]byte, 64)
			g.Signatures = s
			return &g
		}},
		{"DevUnlockGrant", 7, func(s []sigverify.Sig) any {
			return &DevUnlockGrant{DeviceID: "d", Scopes: []string{"params"}, Issued: 1, Expires: 2, KeyID: "k", Signature: make([]byte, 64), Signatures: s}
		}},
	}
	for _, c := range cases {
		without := mustCBOR(t, c.set(nil))
		if _, ok := cborKeys(t, without)[c.key]; ok {
			t.Errorf("%s: key %d present without signatures", c.name, c.key)
		}
		if strings.Contains(mustJSON(t, c.set(nil)), `"signatures"`) {
			t.Errorf("%s: json signatures present without signatures", c.name)
		}
		want := c.set(testSigs)
		b := mustCBOR(t, want)
		keys := cborKeys(t, b)
		if _, ok := keys[c.key]; !ok || len(keys) != len(cborKeys(t, without))+1 {
			t.Errorf("%s: key %d missing", c.name, c.key)
		}
		got := reflect.New(reflect.TypeOf(want).Elem()).Interface()
		if err := cbor.Unmarshal(b, got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: cbor round trip: %v", c.name, err)
		}
		j := mustJSON(t, want)
		if !strings.Contains(j, `"signatures":[{"alg":"Ed25519","kid":"k","sig":"AQ=="}`) {
			t.Errorf("%s: json %s", c.name, j)
		}
		got = reflect.New(reflect.TypeOf(want).Elem()).Interface()
		if err := json.Unmarshal([]byte(j), got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: json round trip: %v", c.name, err)
		}
	}
}

// The strict JSON decoders accept signatures as an optional field and still
// refuse a null, a misspelling or a duplicate.
func TestSignaturesStrictJSON(t *testing.T) {
	blob := BoardDispatchBlob{URL: "https://x.invalid/b", SHA256: strings.Repeat("a", 64), Size: 1}
	tuple := BoardDispatchTuple{BoardID: "b", Selector: blob, SelectorSignature: blob, Signature: make([]byte, 64), Signatures: testSigs}
	hist := HistoricalOriginal{Schema: "s", DTBSignature: blob, Archive: blob, ArchiveSignature: blob, Evidence: blob, EvidenceSignature: blob, AdmissionSignature: make([]byte, 64), Signatures: testSigs}
	tupleNull, histNull := tuple, hist
	tupleNull.Signatures, histNull.Signatures = nil, nil
	nulls := map[string]string{"tuple": mustJSON(t, tupleNull), "historical": mustJSON(t, histNull)}
	for name, v := range map[string]any{"tuple": &tuple, "historical": &hist} {
		j := mustJSON(t, v)
		for bad, in := range map[string]string{
			"null":      strings.TrimSuffix(nulls[name], "}") + `,"signatures":null}`,
			"case":      strings.Replace(j, `"signatures"`, `"Signatures"`, 1),
			"duplicate": strings.Replace(j, `"signatures":`, `"signatures":[],"signatures":`, 1),
		} {
			got := reflect.New(reflect.TypeOf(v).Elem()).Interface()
			if json.Unmarshal([]byte(in), got) == nil {
				t.Errorf("%s %s: accepted %s", name, bad, in)
			}
		}
	}
	// A zero tuple (legacy slot) with signatures is not a zero tuple.
	zero := strings.Replace(mustJSON(t, BoardDispatchTuple{}), `"signature":null`, `"signature":null,"signatures":[]`, 1)
	var d BoardDispatchTuple
	if json.Unmarshal([]byte(zero), &d) == nil {
		t.Fatal("zero tuple with signatures accepted")
	}
}

func TestCloneCopiesSignatures(t *testing.T) {
	tuple := &BoardDispatchTuple{Signatures: []sigverify.Sig{{Alg: "a", KeyID: "k", Sig: []byte{1}}}}
	c := tuple.Clone()
	c.Signatures[0].Sig[0] = 9
	h := &HistoricalOriginal{Dispatch: *tuple, Signatures: []sigverify.Sig{{Alg: "a", KeyID: "k", Sig: []byte{1}}}}
	hc := h.Clone()
	hc.Signatures[0].Sig[0] = 9
	hc.Dispatch.Signatures[0].Sig[0] = 9
	if tuple.Signatures[0].Sig[0] != 1 || h.Signatures[0].Sig[0] != 1 || h.Dispatch.Signatures[0].Sig[0] != 1 {
		t.Fatal("Clone shares signature bytes")
	}
	if (&BoardDispatchTuple{}).Clone().Signatures != nil {
		t.Fatal("nil signatures cloned to non-nil")
	}
}
