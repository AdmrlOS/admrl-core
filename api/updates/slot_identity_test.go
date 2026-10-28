package updates

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestSlotIdentityWireTags(t *testing.T) {
	for _, want := range []struct {
		typ         reflect.Type
		name, json_ string
		cbor        string
	}{
		{reflect.TypeOf(SystemState{}), "SlotManifestSHA256", "slot_manifest_sha256,omitempty", "6,keyasint,omitempty"},
		{reflect.TypeOf(UpdateOperation{}), "SlotManifestSHA256", "slot_manifest_sha256,omitempty", "8,keyasint,omitempty"},
		{reflect.TypeOf(UpdateOperation{}), "RootfsLayerVersion", "rootfs_layer_version,omitempty", "9,keyasint,omitempty"},
	} {
		f, ok := want.typ.FieldByName(want.name)
		if !ok || f.Type.Kind() != reflect.String || f.Tag.Get("json") != want.json_ || f.Tag.Get("cbor") != want.cbor {
			t.Errorf("%s.%s wire tags = %v", want.typ.Name(), want.name, f.Tag)
		}
	}
}

func TestSlotIdentityRoundTripAndOmission(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	in := SystemState{InitVersion: "v1", SlotManifestSHA256: sha, Layers: map[string]string{"rootfs": "r"}}
	raw, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out SystemState
	if err := cbor.Unmarshal(raw, &out); err != nil || out.SlotManifestSHA256 != sha {
		t.Fatalf("round trip = %+v, %v", out, err)
	}

	// Slots installed before the agent recorded an identity add nothing to the wire.
	empty, _ := json.Marshal(SystemState{InitVersion: "v1"})
	if strings.Contains(string(empty), "slot_manifest_sha256") {
		t.Fatalf("empty identity serialized: %s", empty)
	}
	op, _ := json.Marshal(UpdateOperation{Component: "rootfs"})
	if strings.Contains(string(op), "slot_manifest_sha256") || strings.Contains(string(op), "rootfs_layer_version") {
		t.Fatalf("empty operation identity serialized: %s", op)
	}

	// An agent without the field must still decode the new state.
	type oldState struct {
		InitVersion string `cbor:"1,keyasint"`
	}
	var old oldState
	if err := cbor.Unmarshal(raw, &old); err != nil || old.InitVersion != "v1" {
		t.Fatalf("old decoder = %+v, %v", old, err)
	}
}
