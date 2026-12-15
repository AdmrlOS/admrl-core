package updates

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The file and delta shapes deployed before hops existed.
type preHopsDelta struct {
	BaseSHA256 string `json:"base_sha256" cbor:"1,keyasint"`
	URL        string `json:"url" cbor:"2,keyasint"`
	SHA256     string `json:"sha256" cbor:"3,keyasint"`
	Size       int64  `json:"size" cbor:"4,keyasint"`
	TargetSize int64  `json:"target_size" cbor:"5,keyasint"`
	Signature  []byte `json:"signature" cbor:"6,keyasint"`
}

type preHopsFile struct {
	Path   string         `json:"path" cbor:"1,keyasint"`
	URL    string         `json:"url" cbor:"2,keyasint"`
	SHA256 string         `json:"sha256" cbor:"3,keyasint"`
	Deltas []preHopsDelta `json:"deltas,omitempty" cbor:"5,keyasint,omitempty"`
}

// A file without hops must encode to the bytes deployed agents and stored
// records already hold; with hops, an old decoder must still read it and lose
// nothing it knew.
func TestHopsAreAdditiveOnTheWire(t *testing.T) {
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	direct := FileDelta{BaseSHA256: "b1", URL: "https://x/system/blobs/p2", SHA256: "p2", Size: 3, TargetSize: 9, Signature: []byte{1}}
	file := UpdateFile{Path: "rootfs.verity.squashfs", URL: "https://x/f", SHA256: "t", Deltas: []FileDelta{direct}}
	old := preHopsFile{Path: file.Path, URL: file.URL, SHA256: file.SHA256,
		Deltas: []preHopsDelta{{BaseSHA256: "b1", URL: direct.URL, SHA256: "p2", Size: 3, TargetSize: 9, Signature: []byte{1}}}}
	for _, codec := range []struct {
		name      string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		{"JSON", json.Marshal, json.Unmarshal},
		{"CBOR", canonical.Marshal, cbor.Unmarshal},
	} {
		t.Run(codec.name, func(t *testing.T) {
			got, err := codec.marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := codec.marshal(old)
			if !bytes.Equal(got, want) {
				t.Fatalf("a file without hops changed on the wire:\n got %x\nwant %x", got, want)
			}
			hopped := file
			hopped.Hops = []FileDelta{{BaseSHA256: "b0", URL: "https://x/system/blobs/p1", SHA256: "p1", Size: 2, TargetSize: 8, Signature: []byte{2}, TargetSHA256: "b1"}}
			wire, err := codec.marshal(hopped)
			if err != nil {
				t.Fatal(err)
			}
			var back UpdateFile
			if err := codec.unmarshal(wire, &back); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(back, hopped) {
				t.Fatalf("round trip = %+v, want %+v", back, hopped)
			}
			var seen preHopsFile
			if err := codec.unmarshal(wire, &seen); err != nil {
				t.Fatalf("old decoder rejects hops: %v", err)
			}
			if !reflect.DeepEqual(seen, old) {
				t.Fatalf("old decoder saw %+v, want %+v", seen, old)
			}
		})
	}
	// Key numbers are the contract with deployed and future agents.
	wire, _ := canonical.Marshal(UpdateFile{Path: "p", URL: "u", SHA256: "s", Hops: []FileDelta{{BaseSHA256: "a", URL: "u", SHA256: "c", Size: 1, TargetSize: 2, Signature: []byte{}, TargetSHA256: "b"}}})
	if got, want := hex.EncodeToString(wire), "a40161700261750361730881a70161610261750361630401050206400761"+"62"; got != want {
		t.Fatalf("hop encoding = %s, want %s", got, want)
	}
	op, _ := canonical.Marshal(UpdateOperation{Component: "initram", Version: "v", Hops: []FileDelta{{TargetSHA256: "b"}}})
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(op, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[16]; !ok {
		t.Fatal("operation hops must be CBOR key 16")
	}
	var legacy oldUpdateOperation
	if err := cbor.Unmarshal(op, &legacy); err != nil {
		t.Fatalf("old decoder rejects operation hops: %v", err)
	}
}
