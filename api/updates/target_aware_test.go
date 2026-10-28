package updates

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestSystemHeaderTargetAwareWireCompatibility(t *testing.T) {
	typ := reflect.TypeOf(SystemHeader{})
	for _, want := range []struct{ name, json, cbor string }{
		{"Architecture", "architecture", "1,keyasint"},
		{"DeviceID", "device_id,omitempty", "2,keyasint,omitempty"},
		{"Board", "board", "3,keyasint"},
		{"Model", "model,omitempty", "4,keyasint,omitempty"},
		{"HardwareRev", "hardware_rev,omitempty", "5,keyasint,omitempty"},
		{"Target", "target,omitempty", "6,keyasint,omitempty"},
		{"TargetAware", "target_aware,omitempty", "7,keyasint,omitempty"},
	} {
		field, ok := typ.FieldByName(want.name)
		if !ok || field.Tag.Get("json") != want.json || field.Tag.Get("cbor") != want.cbor {
			t.Errorf("%s: got %v, want json:%q cbor:%q", want.name, field, want.json, want.cbor)
		}
	}
	legacy := SystemHeader{Architecture: "amd64", Board: "physical-board", Target: "x86-nvidia"}
	field := reflect.ValueOf(&legacy).Elem().FieldByName("TargetAware")
	if !field.IsValid() || field.Kind() != reflect.Bool {
		t.Fatal("SystemHeader.TargetAware bool is missing")
	}
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, codec := range []struct {
		name      string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
		legacy    any
	}{
		{"JSON", json.Marshal, json.Unmarshal, map[string]any{"architecture": "amd64", "board": "physical-board", "target": "x86-nvidia"}},
		{"CBOR", canonical.Marshal, cbor.Unmarshal, map[int]any{1: "amd64", 3: "physical-board", 6: "x86-nvidia"}},
	} {
		t.Run(codec.name, func(t *testing.T) {
			oldWire, err := codec.marshal(codec.legacy)
			if err != nil {
				t.Fatal(err)
			}
			var oldDecoded SystemHeader
			if err := codec.unmarshal(oldWire, &oldDecoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(oldDecoded, legacy) {
				t.Fatalf("legacy decode = %+v, want %+v", oldDecoded, legacy)
			}
			for _, aware := range []bool{false, true} {
				want := legacy
				reflect.ValueOf(&want).Elem().FieldByName("TargetAware").SetBool(aware)
				wire, err := codec.marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				if codec.name == "JSON" {
					var fields map[string]json.RawMessage
					if err := json.Unmarshal(wire, &fields); err != nil {
						t.Fatal(err)
					}
					value, present := fields["target_aware"]
					if present != aware || (aware && string(value) != "true") {
						t.Fatalf("JSON target_aware: %s", wire)
					}
				} else {
					var fields map[int]cbor.RawMessage
					if err := cbor.Unmarshal(wire, &fields); err != nil {
						t.Fatal(err)
					}
					value, present := fields[7]
					if present != aware || (aware && !bytes.Equal(value, []byte{0xf5})) {
						t.Fatalf("CBOR key 7: %x", wire)
					}
					if !aware && !bytes.Equal(wire, oldWire) {
						t.Fatalf("false changed canonical legacy CBOR: %x != %x", wire, oldWire)
					}
				}
				var got SystemHeader
				if err := codec.unmarshal(wire, &got); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("round trip = %+v, want %+v", got, want)
				}
			}
		})
	}
}
