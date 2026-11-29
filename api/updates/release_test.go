package updates

import (
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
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
}
