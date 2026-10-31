package updates

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Deployed agents (CompressedURL era and older) must keep decoding an
// operation that carries Deltas, and an empty list must stay off the wire.
func TestOperationDeltasRoundTripAndOldDecoder(t *testing.T) {
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	op := UpdateOperation{Component: "initram", Version: "v2", URL: "https://x/admrl", SHA256: "ab",
		CompressedURL: "https://x/admrl.zst",
		Deltas:        []FileDelta{{BaseSHA256: "cd", URL: "https://x/system/blobs/ef", SHA256: "ef", Size: 3, TargetSize: 9}}}
	for _, codec := range []struct {
		name      string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		{"JSON", json.Marshal, json.Unmarshal},
		{"CBOR", canonical.Marshal, cbor.Unmarshal},
	} {
		t.Run(codec.name, func(t *testing.T) {
			wire, err := codec.marshal(op)
			if err != nil {
				t.Fatal(err)
			}
			var got UpdateOperation
			if err := codec.unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, op) {
				t.Fatalf("round trip = %+v, want %+v", got, op)
			}
			var old oldUpdateOperation
			if err := codec.unmarshal(wire, &old); err != nil {
				t.Fatalf("old decoder rejects deltas: %v", err)
			}
			if old.URL != op.URL || old.SHA256 != op.SHA256 {
				t.Fatalf("old decoder lost fields: %+v", old)
			}
			plain := op
			plain.Deltas = nil
			b, _ := codec.marshal(plain)
			if codec.name == "CBOR" {
				var keys map[int]cbor.RawMessage
				if err := cbor.Unmarshal(wire, &keys); err != nil {
					t.Fatal(err)
				}
				if _, ok := keys[11]; !ok {
					t.Fatal("deltas must be CBOR key 11")
				}
				keys = nil
				if err := cbor.Unmarshal(b, &keys); err != nil {
					t.Fatal(err)
				}
				if _, ok := keys[11]; ok {
					t.Fatal("empty deltas must be omitted")
				}
			} else if string(b) == string(wire) {
				t.Fatal("deltas missing from JSON")
			}
		})
	}
}
