package desired

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// SecretRef key 5 (sealed): absent when empty, kept in config content.
func TestSecretRefSealed(t *testing.T) {
	type oldRef struct {
		ID     string `cbor:"1,keyasint,omitempty"`
		Path   string `cbor:"2,keyasint,omitempty"`
		SHA256 string `cbor:"3,keyasint,omitempty"`
		Mode   uint32 `cbor:"4,keyasint,omitempty"`
	}
	clear := SecretRef{ID: "s1", Path: "/etc/app/key", SHA256: "aa", Mode: 0o600}
	if now, was := mustMarshal(t, &clear), mustMarshal(t, oldRef{clear.ID, clear.Path, clear.SHA256, clear.Mode}); !bytes.Equal(now, was) {
		t.Fatalf("clear ref changed: %x vs %x", now, was)
	}
	if j, _ := json.Marshal(&clear); bytes.Contains(j, []byte("sealed")) {
		t.Fatalf("json %s", j)
	}
	hash := strings.Repeat("ab", 32)
	sealed := SecretRef{ID: "s1", Path: "/etc/app/key", Mode: 0o600, Sealed: hash}
	b := mustMarshal(t, &sealed)
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || hex.EncodeToString(keys[5]) != "7840"+hex.EncodeToString([]byte(hash)) || keys[3] != nil {
		t.Fatalf("key 5: %x %v", b, err)
	}
	var old oldRef
	if err := cbor.Unmarshal(b, &old); err != nil || old.ID != "s1" {
		t.Fatalf("old decoder: %v", err)
	}

	// The config approval covers the sealed hash: it is in the view, and
	// another hash is another content.
	bundle := func(h string) []byte {
		b := approvalFixture()
		b.SecretRefs = []SecretRef{{ID: "s1", Path: "/etc/app/key", Mode: 0o600, Sealed: h}}
		return mustMarshal(t, b)
	}
	view, err := ApprovalView(bundle(hash))
	if err != nil || !bytes.Contains(view, []byte(hash)) {
		t.Fatalf("view without the sealed hash: %v", err)
	}
	if content(t, bundle(hash)) == content(t, bundle(strings.Repeat("cd", 32))) {
		t.Fatal("sealed hash not in config content")
	}
}

// Push key 8 (sealed): absent when empty, outside the bundle, so config
// content does not move; an old decoder reads the rest.
func TestPushSealed(t *testing.T) {
	type oldPush struct {
		Bundle             *Bundle  `cbor:"1,keyasint,omitempty"`
		RevisionHint       string   `cbor:"2,keyasint,omitempty"`
		Generation         int64    `cbor:"3,keyasint,omitempty"`
		StageOnly          bool     `cbor:"4,keyasint,omitempty"`
		ClearLocalOverride []string `cbor:"5,keyasint,omitempty"`
		PullJitterSeconds  int      `cbor:"6,keyasint,omitempty"`
		OrgControl         []byte   `cbor:"7,keyasint,omitempty"`
	}
	full := Push{Bundle: approvalFixture(), Generation: 7, OrgControl: []byte{0xa1, 0x01, 0x80}}
	was := detMarshal(t, oldPush{Bundle: full.Bundle, Generation: full.Generation, OrgControl: full.OrgControl})
	if now := detMarshal(t, &full); !bytes.Equal(now, was) {
		t.Fatal("push without sealed items changed")
	}
	if j, _ := json.Marshal(&full); bytes.Contains(j, []byte(`"sealed"`)) {
		t.Fatal("json without sealed items")
	}
	with := full
	with.Sealed = []byte{0x81, 0xa0}
	b := detMarshal(t, &with)
	var keys, keysWas map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || hex.EncodeToString(keys[8]) != "4281a0" {
		t.Fatalf("key 8: %v", err)
	}
	if err := cbor.Unmarshal(was, &keysWas); err != nil || !bytes.Equal(keys[1], keysWas[1]) || content(t, keys[1]) != content(t, keysWas[1]) {
		t.Fatalf("bundle bytes moved: %v", err)
	}
	var old oldPush
	if err := cbor.Unmarshal(b, &old); err != nil || old.Generation != 7 || old.Bundle == nil {
		t.Fatalf("old decoder: %v", err)
	}
	if alone := detMarshal(t, &Push{Sealed: []byte{0x81, 0xa0}}); hex.EncodeToString(alone) != "a1084281a0" {
		t.Fatalf("alone %x", alone)
	}
}

// detMarshal encodes core deterministic, so a bundle with maps gives the
// same bytes every time.
func detMarshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := approvalEnc.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
