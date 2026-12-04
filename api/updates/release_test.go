package updates

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

const testReleaseManifest = `{"schema":"admiral.system-manifest/v1","component":"system","target":"t","architecture":"arm64","version":"v1",
"layers":{"rootfs":{"version":"v1","files":["rootfs.img"]}},"future_field":{"x":1},
"files":[{"path":"rootfs.img","url":"https://example.invalid/r","sha256":"aa","size":1},{"path":"Image","sha256":"bb"}]}`

func TestReleaseManifestCovers(t *testing.T) {
	m, err := ParseReleaseManifest([]byte(testReleaseManifest))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		component, version, path, sha string
		want                          bool
	}{
		{"system", "v9-composed", "rootfs.img", "aa", true}, // slot file: version not compared
		{"system", "v1", "rootfs.img", "bb", false},         // another file's hash
		{"system", "v1", "other.img", "aa", false},
		{"initram", "v1", "rootfs.img", "aa", false},
		{"system", "v1", "", "bb", true},
		{"system", "v2", "", "bb", false},
		{"system", "v1", "", "", false},
		{"system", "v1", "rootfs.img", "", false},
	} {
		if got := m.Covers(c.component, c.version, c.path, c.sha); got != c.want {
			t.Errorf("Covers(%q,%q,%q,%q) = %v", c.component, c.version, c.path, c.sha, got)
		}
	}
	if (*ReleaseManifestView)(nil).Covers("system", "v1", "", "aa") {
		t.Error("nil manifest covers")
	}
}

func TestParseReleaseManifestRefuses(t *testing.T) {
	for name, in := range map[string]string{
		"schema": `{"schema":"admiral-board/v1","files":[]}`,
		"json":   `{`,
		"size":   `{"schema":"admiral.system-manifest/v1","x":"` + strings.Repeat("a", MaxSignedReleaseSize) + `"}`,
	} {
		if _, err := ParseReleaseManifest([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An agent or backend that does not know the new keys must decode the same
// bytes unchanged, and an operation without Releases must encode as before.
func TestReleasesAreAdditive(t *testing.T) {
	type oldOp struct {
		Component string `cbor:"1,keyasint"`
		Version   string `cbor:"2,keyasint"`
	}
	plain, _ := cbor.Marshal(UpdateOperation{Component: "c", Version: "v"})
	old, _ := cbor.Marshal(oldOp{Component: "c", Version: "v"})
	if string(plain) != string(old) {
		t.Fatal("an operation without Releases changed encoding")
	}
	b, err := cbor.Marshal(UpdateOperation{Component: "c", Version: "v", Releases: []SignedRelease{{Manifest: []byte("m"), Signature: []byte("s"), KeyID: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	var o oldOp
	if err := cbor.Unmarshal(b, &o); err != nil || o.Component != "c" {
		t.Fatalf("old decoder: %+v %v", o, err)
	}
	var n UpdateOperation
	if err := cbor.Unmarshal(b, &n); err != nil || len(n.Releases) != 1 || n.Releases[0].KeyID != "k" {
		t.Fatalf("round trip: %+v %v", n, err)
	}
	h, _ := cbor.Marshal(SystemHeader{Architecture: "a", Board: "b"})
	var back SystemHeader
	hb, _ := cbor.Marshal(SystemHeader{Architecture: "a", Board: "b", ReleaseAware: true})
	if err := cbor.Unmarshal(hb, &back); err != nil || !back.ReleaseAware || len(hb) <= len(h) {
		t.Fatalf("header: %+v %v", back, err)
	}

	// SignedRelease keys 4 (Signatures) and 5 (LogProof).
	type oldRelease struct {
		Manifest  []byte `json:"manifest" cbor:"1,keyasint"`
		Signature []byte `json:"signature" cbor:"2,keyasint"`
		KeyID     string `json:"key_id" cbor:"3,keyasint"`
	}
	legacy := oldRelease{Manifest: []byte("m"), Signature: []byte("s"), KeyID: "k"}
	cur := SignedRelease{Manifest: []byte("m"), Signature: []byte("s"), KeyID: "k"}
	if !bytes.Equal(mustCBOR(t, legacy), mustCBOR(t, cur)) || mustJSON(t, legacy) != mustJSON(t, cur) {
		t.Fatal("a release without Signatures or LogProof changed encoding")
	}
	var fromOld SignedRelease
	if err := cbor.Unmarshal(mustCBOR(t, legacy), &fromOld); err != nil || !reflect.DeepEqual(fromOld, cur) {
		t.Fatalf("new decoder, old encoding: %+v %v", fromOld, err)
	}
	full := goldenRelease()
	fb := mustCBOR(t, full)
	if _, ok := cborKeys(t, fb)[4]; !ok {
		t.Fatal("key 4 missing")
	}
	if _, ok := cborKeys(t, fb)[5]; !ok {
		t.Fatal("key 5 missing")
	}
	var asOld oldRelease
	if err := cbor.Unmarshal(fb, &asOld); err != nil || asOld.KeyID != full.KeyID || !bytes.Equal(asOld.Signature, full.Signature) {
		t.Fatalf("old decoder: %+v %v", asOld, err)
	}
	var back2 SignedRelease
	if err := cbor.Unmarshal(fb, &back2); err != nil || !reflect.DeepEqual(back2, full) {
		t.Fatalf("round trip: %+v %v", back2, err)
	}
	if err := json.Unmarshal([]byte(mustJSON(t, full)), &back2); err != nil || !reflect.DeepEqual(back2, full) {
		t.Fatalf("json round trip: %+v %v", back2, err)
	}
}

// goldenRelease is the SignedRelease of testdata/signed-release.cbor.hex.
// Signature bytes are placeholders: the golden pins the encoding, not a key.
func goldenRelease() SignedRelease {
	return SignedRelease{
		Manifest:  []byte(`{"schema":"admiral.system-manifest/v1","component":"system","architecture":"arm64","version":"v1","sequence":42,"files":[]}`),
		Signature: bytes.Repeat([]byte{0xee}, 64),
		KeyID:     "gh-staging-v2",
		Signatures: []sigverify.Sig{
			{Alg: sigverify.AlgEd25519, KeyID: "gh-staging-v2", Sig: []byte{1, 2, 3, 4}},
			{Alg: sigverify.AlgMLDSA87, KeyID: "gh-staging-v2", Sig: []byte{5, 6, 7, 8}},
			{Alg: sigverify.AlgSLHDSASHA2192, KeyID: "gh-staging-v2", Sig: []byte{9, 10, 11, 12}},
		},
		LogProof: []byte{0xaa, 0xbb},
	}
}

func TestSignedReleaseGolden(t *testing.T) {
	const name = "testdata/signed-release.cbor.hex"
	got := hex.EncodeToString(mustCBOR(t, goldenRelease())) + "\n"
	if *update {
		if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("%s drift; run go test ./api/updates -run TestSignedReleaseGolden -update\n got %s", name, got)
	}
	// The golden holds three tagged signatures in order.
	var r SignedRelease
	raw, _ := hex.DecodeString(strings.TrimSpace(string(want)))
	if err := cbor.Unmarshal(raw, &r); err != nil || len(r.Signatures) != 3 || r.Signatures[2].Alg != sigverify.AlgSLHDSASHA2192 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestSignedReleaseSigBytes(t *testing.T) {
	r := goldenRelease()
	if got := r.SigBytes(); got != 14 {
		t.Fatalf("SigBytes = %d", got)
	}
	if (&SignedRelease{}).SigBytes() != 0 {
		t.Fatal("empty release")
	}
}

func TestReleaseManifestSequence(t *testing.T) {
	m, err := ParseReleaseManifest(goldenRelease().Manifest)
	if err != nil || m.Sequence != 42 {
		t.Fatalf("%+v %v", m, err)
	}
	m, err = ParseReleaseManifest([]byte(testReleaseManifest))
	if err != nil || m.Sequence != 0 {
		t.Fatalf("absent sequence: %+v %v", m, err)
	}
}
