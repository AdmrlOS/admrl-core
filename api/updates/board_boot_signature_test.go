package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Frozen pre-v2 decoder. Do not embed BoardArtifact: that would learn key 11.
type legacyBoardArtifactV1 struct {
	BoardID     string `json:"board_id" cbor:"1,keyasint" bson:"board_id"`
	Revision    uint32 `json:"revision" cbor:"2,keyasint" bson:"revision"`
	BaseTarget  string `json:"base_target" cbor:"3,keyasint" bson:"base_target"`
	BaseVersion string `json:"base_version" cbor:"4,keyasint" bson:"base_version"`
	BaseRelease string `json:"base_release" cbor:"5,keyasint" bson:"base_release"`
	URL         string `json:"url" cbor:"6,keyasint" bson:"url"`
	SHA256      string `json:"sha256" cbor:"7,keyasint" bson:"sha256"`
	Size        int64  `json:"size" cbor:"8,keyasint" bson:"size"`
	KeyID       string `json:"key_id" cbor:"9,keyasint" bson:"key_id"`
	Signature   []byte `json:"signature" cbor:"10,keyasint" bson:"signature"`
}

func (a legacyBoardArtifactV1) statement() []byte {
	return BoardStatement(a.BoardID, a.Revision, a.BaseTarget, a.BaseVersion, a.BaseRelease, a.SHA256, a.Size)
}

// Exact vector in BSP 3ff35d9 scripts/release/test-board-boot-signature.py,
// BoardBootTests.artifact / test_v2_exact_vector_and_strictness. URLs are added
// only for transport; they do not change that statement.
func vectorArtifactV2() BoardArtifact {
	return BoardArtifact{
		BoardID: "seeed-j4012", Revision: 1, BaseTarget: "nvidia-tegra234", BaseVersion: "1.2.3",
		BaseRelease: "base-1.2.0-ci-123-1-" + strings.Repeat("a", 40),
		URL:         "https://releases.example.test/system/blobs/" + strings.Repeat("b", 64),
		SHA256:      strings.Repeat("b", 64), Size: 1234, KeyID: "release-test",
		BootSignature: &BoardBootSignature{
			URL:    "https://releases.example.test/system/blobs/" + strings.Repeat("c", 64),
			SHA256: strings.Repeat("c", 64), Size: 310,
		},
	}
}

const wantBoardStatementV2 = "admiral-board/v2\nboard=seeed-j4012\nrevision=1\ntarget=nvidia-tegra234\nversion=1.2.3\nbase_release=base-1.2.0-ci-123-1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\ndtb=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\ndtb_size=1234\nboot_sig=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\nboot_sig_size=310\n"

func canonicalCBOR(t *testing.T, v any) []byte {
	t.Helper()
	enc, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := enc.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBoardV2SignedVector(t *testing.T) {
	a := vectorArtifactV2()
	if string(a.Statement()) != wantBoardStatementV2 {
		t.Fatalf("statement: %q", a.Statement())
	}
	if got := BoardStatementV2(a.BoardID, a.Revision, a.BaseTarget, a.BaseVersion, a.BaseRelease, a.SHA256, a.Size, a.BootSignature.SHA256, a.BootSignature.Size); !bytes.Equal(got, a.Statement()) {
		t.Fatal("helper drift")
	}
	priv := ed25519.NewKeyFromSeed(testSeed)
	a.Signature = ed25519.Sign(priv, a.Statement())
	v := signedVector{
		Comment: "TEST KEY ONLY. seed = bytes 0x00..0x1f. BSP 3ff35d9 test_v2_exact_vector_and_strictness statement; URLs excluded. Regenerate: go test ./api/updates -run TestBoardV2SignedVector -update",
		SeedHex: hex.EncodeToString(testSeed), PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)), Statement: wantBoardStatementV2, Artifact: &a,
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	fixtures := map[string][]byte{
		"testdata/board-artifact-v2.json":      raw,
		"testdata/board-artifact-v2.cbor.hex":  []byte(hex.EncodeToString(canonicalCBOR(t, a)) + "\n"),
		"testdata/board-artifact-v2.statement": []byte(wantBoardStatementV2),
	}
	for path, want := range fixtures {
		if *update {
			if err := os.WriteFile(path, want, 0644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("stale fixture %s", path)
		}
	}
	var got signedVector
	committed, err := os.ReadFile("testdata/board-artifact-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(committed, &got); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(got.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Artifact.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.Statement != string(got.Artifact.Statement()) || !ed25519.Verify(pub, got.Artifact.Statement(), got.Artifact.Signature) {
		t.Fatal("committed vector does not verify")
	}
	for name, mut := range map[string]func(*BoardArtifact){
		"board":              func(a *BoardArtifact) { a.BoardID = "another-board" },
		"revision":           func(a *BoardArtifact) { a.Revision++ },
		"target":             func(a *BoardArtifact) { a.BaseTarget = "another-target" },
		"version":            func(a *BoardArtifact) { a.BaseVersion = "1.2.4" },
		"base":               func(a *BoardArtifact) { a.BaseRelease = "another-base" },
		"dtb hash":           func(a *BoardArtifact) { a.SHA256 = strings.Repeat("d", 64) },
		"dtb size":           func(a *BoardArtifact) { a.Size++ },
		"boot hash":          func(a *BoardArtifact) { a.BootSignature.SHA256 = strings.Repeat("d", 64) },
		"boot size":          func(a *BoardArtifact) { a.BootSignature.Size++ },
		"descriptor removed": func(a *BoardArtifact) { a.BootSignature = nil },
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			boot := *a.BootSignature
			b.BootSignature = &boot
			mut(&b)
			if ed25519.Verify(pub, b.Statement(), b.Signature) {
				t.Fatal("tamper verified")
			}
		})
	}
	a.URL += "?X-Amz-Signature=a%2Fb+z&X-Amz-Expires=600"
	a.BootSignature.URL = "https://delivery.example.test:8443/arbitrary/path?token=a%2Fb+z&expires=1"
	a.KeyID = "alias-for-same-key"
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, a.Statement(), a.Signature) {
		t.Fatal("transport changed signed bytes")
	}
}

func TestBoardV2WireAndOldDecoder(t *testing.T) {
	a := vectorArtifactV2()
	priv := ed25519.NewKeyFromSeed(testSeed)
	a.Signature = ed25519.Sign(priv, a.Statement())
	raw := canonicalCBOR(t, a)
	keys := cborKeys(t, raw)
	if len(keys) != 11 {
		t.Fatal("outer keys", keys)
	}
	nested := cborKeys(t, keys[11])
	if len(nested) != 3 {
		t.Fatal("nested keys", nested)
	}
	for _, k := range []int{1, 2, 3} {
		if _, ok := nested[k]; !ok {
			t.Fatalf("nested key %d missing", k)
		}
	}
	for name, codec := range map[string]struct {
		encode func(any) ([]byte, error)
		decode func([]byte, any) error
	}{
		"json": {json.Marshal, json.Unmarshal}, "cbor": {cbor.Marshal, cbor.Unmarshal},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := codec.encode(a)
			if err != nil {
				t.Fatal(err)
			}
			var got BoardArtifact
			if err := codec.decode(data, &got); err != nil || !reflect.DeepEqual(a, got) {
				t.Fatalf("round trip: %v %+v", err, got)
			}
			var old legacyBoardArtifactV1
			if err := codec.decode(data, &old); err != nil {
				t.Fatal(err)
			}
			if old.BoardID != a.BoardID || !bytes.Equal(old.Signature, a.Signature) {
				t.Fatal("old decoder dropped known fields")
			}
			if ed25519.Verify(priv.Public().(ed25519.PublicKey), old.statement(), old.Signature) {
				t.Fatal("old decoder accepted v2 crypto")
			}
		})
	}
	// nil, JSON null and CBOR null all mean legacy, never an incomplete v2 pair.
	a.BootSignature = nil
	a.Signature = ed25519.Sign(priv, a.Statement())
	data := []byte(mustJSON(t, a))
	var old legacyBoardArtifactV1
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Statement(), old.statement()) || mustJSON(t, a) != mustJSON(t, old) || !bytes.Equal(canonicalCBOR(t, a), canonicalCBOR(t, old)) {
		t.Fatal("nil v1 drift")
	}
	if !ed25519.Verify(priv.Public().(ed25519.PublicKey), old.statement(), old.Signature) {
		t.Fatal("v1 no longer verifies")
	}
	var null BoardArtifact
	if err := json.Unmarshal(append(data[:len(data)-1], []byte(",\"boot_signature\":null}")...), &null); err != nil || null.BootSignature != nil || !bytes.Equal(null.Statement(), a.Statement()) {
		t.Fatalf("JSON null: %v", err)
	}
	m := cborKeys(t, canonicalCBOR(t, a))
	m[11] = cbor.RawMessage{0xf6}
	if err := cbor.Unmarshal(canonicalCBOR(t, m), &null); err != nil || null.BootSignature != nil || !bytes.Equal(null.Statement(), a.Statement()) {
		t.Fatalf("CBOR null: %v", err)
	}
	if BoardBootSignatureFile != "board.dtb.sig" {
		t.Fatal(BoardBootSignatureFile)
	}
	typ := reflect.TypeOf(BoardBootSignature{})
	if typ.NumField() != 3 {
		t.Fatal("caller filename or other field added")
	}
	for i, name := range []string{"url", "sha256", "size"} {
		if tag := typ.Field(i).Tag.Get("bson"); tag != name {
			t.Fatalf("BSON tag: %s", tag)
		}
	}
	f, _ := reflect.TypeOf(BoardArtifact{}).FieldByName("BootSignature")
	if f.Tag.Get("bson") != "boot_signature,omitempty" {
		t.Fatal(f.Tag)
	}
}

func TestBoardV2Validation(t *testing.T) {
	ok := vectorArtifactV2()
	ok.Signature = make([]byte, 64)
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*BoardArtifact){
		"empty descriptor":  func(a *BoardArtifact) { a.BootSignature = &BoardBootSignature{} },
		"empty URL":         func(a *BoardArtifact) { a.BootSignature.URL = "" },
		"http":              func(a *BoardArtifact) { a.BootSignature.URL = "http://example.test/sig" },
		"relative":          func(a *BoardArtifact) { a.BootSignature.URL = "/sig" },
		"opaque":            func(a *BoardArtifact) { a.BootSignature.URL = "https:sig" },
		"no host":           func(a *BoardArtifact) { a.BootSignature.URL = "https:///sig" },
		"credentials":       func(a *BoardArtifact) { a.BootSignature.URL = "https://u:p@example.test/sig" },
		"empty user":        func(a *BoardArtifact) { a.BootSignature.URL = "https://@example.test/sig" },
		"fragment":          func(a *BoardArtifact) { a.BootSignature.URL = "https://example.test/sig#f" },
		"empty fragment":    func(a *BoardArtifact) { a.BootSignature.URL = "https://example.test/sig#" },
		"bad escape":        func(a *BoardArtifact) { a.BootSignature.URL = "https://example.test/%zz" },
		"bad port":          func(a *BoardArtifact) { a.BootSignature.URL = "https://example.test:abc/sig" },
		"newline URL":       func(a *BoardArtifact) { a.BootSignature.URL = "https://example.test/\nsig" },
		"DTB http":          func(a *BoardArtifact) { a.URL = "http://example.test/dtb" },
		"DTB credentials":   func(a *BoardArtifact) { a.URL = "https://u@example.test/dtb" },
		"upper hash":        func(a *BoardArtifact) { a.BootSignature.SHA256 = strings.Repeat("A", 64) },
		"short hash":        func(a *BoardArtifact) { a.BootSignature.SHA256 = "c" },
		"nonhex hash":       func(a *BoardArtifact) { a.BootSignature.SHA256 = strings.Repeat("g", 64) },
		"hash newline":      func(a *BoardArtifact) { a.BootSignature.SHA256 += "\n" },
		"zero size":         func(a *BoardArtifact) { a.BootSignature.Size = 0 },
		"negative size":     func(a *BoardArtifact) { a.BootSignature.Size = -1 },
		"oversize":          func(a *BoardArtifact) { a.BootSignature.Size = 65537 },
		"non ASCII target":  func(a *BoardArtifact) { a.BaseTarget = "tárget" },
		"non ASCII version": func(a *BoardArtifact) { a.BaseVersion = "v\ufffd" },
		"non ASCII release": func(a *BoardArtifact) { a.BaseRelease = "r\u200b" },
		"invalid UTF8":      func(a *BoardArtifact) { a.BaseVersion = "v\xff" },
		"newline token":     func(a *BoardArtifact) { a.BaseRelease = "r\nx=1" },
		"equals token":      func(a *BoardArtifact) { a.BaseVersion = "v=1" },
		"space token":       func(a *BoardArtifact) { a.BaseTarget = "t t" },
		"DEL token":         func(a *BoardArtifact) { a.BaseRelease = "r\x7f" },
	} {
		t.Run(name, func(t *testing.T) {
			a := ok
			b := *ok.BootSignature
			a.BootSignature = &b
			mut(&a)
			if a.Validate() == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, size := range []int64{1, 65536} {
		a := ok
		b := *ok.BootSignature
		a.BootSignature = &b
		b.Size = size
		if err := a.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	// Exhaust the printable-ASCII token boundary, without changing legacy v1 rules.
	for n := 0; n < 256; n++ {
		a := ok
		a.BaseVersion = string([]byte{'v', byte(n)})
		want := n >= 33 && n <= 126 && n != 61
		if got := a.Validate() == nil; got != want {
			t.Fatalf("token byte %d: got %v want %v", n, got, want)
		}
	}
	legacy := ok
	legacy.BootSignature = nil
	legacy.URL = "legacy opaque URL"
	legacy.BaseVersion = "v-é"
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy validation changed: %v", err)
	}
	if (*BoardArtifact)(nil).Validate() == nil || (*BoardBootSignature)(nil).Validate() == nil {
		t.Fatal("nil accepted")
	}
}
