package updates

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// oldUpdateOperation is UpdateOperation as deployed agents decode it, before
// CompressedURL existed.
type oldUpdateOperation struct {
	Component          string            `json:"component" cbor:"1,keyasint"`
	Version            string            `json:"version" cbor:"2,keyasint"`
	URL                string            `json:"url,omitempty" cbor:"3,keyasint,omitempty"`
	SHA256             string            `json:"sha256,omitempty" cbor:"4,keyasint,omitempty"`
	Force              bool              `json:"force,omitempty" cbor:"5,keyasint,omitempty"`
	Requires           map[string]string `json:"requires,omitempty" cbor:"6,keyasint,omitempty"`
	Files              []UpdateFile      `json:"files,omitempty" cbor:"7,keyasint,omitempty"`
	SlotManifestSHA256 string            `json:"slot_manifest_sha256,omitempty" cbor:"8,keyasint,omitempty"`
	RootfsLayerVersion string            `json:"rootfs_layer_version,omitempty" cbor:"9,keyasint,omitempty"`
}

func TestCompressedURLRoundTripAndOldDecoder(t *testing.T) {
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	op := UpdateOperation{Component: "initram", Version: "v1", URL: "https://x/admrl", SHA256: "ab", CompressedURL: "https://x/admrl.zst"}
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
				t.Fatalf("old decoder rejects compressed_url: %v", err)
			}
			if old.URL != op.URL || old.SHA256 != op.SHA256 || old.Component != "initram" {
				t.Fatalf("old decoder lost fields: %+v", old)
			}
			// Unset stays off the wire entirely.
			op2 := op
			op2.CompressedURL = ""
			plain, _ := codec.marshal(op2)
			var back UpdateOperation
			if err := codec.unmarshal(plain, &back); err != nil || back.CompressedURL != "" {
				t.Fatalf("empty compressed_url: %v %q", err, back.CompressedURL)
			}
			if codec.name == "CBOR" {
				var keys map[int]cbor.RawMessage
				if err := cbor.Unmarshal(wire, &keys); err != nil {
					t.Fatal(err)
				}
				if _, ok := keys[10]; !ok {
					t.Fatal("compressed_url must be CBOR key 10")
				}
				if err := cbor.Unmarshal(plain, &keys); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
