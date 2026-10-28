package updates

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestUpdateManifestWireTags(t *testing.T) {
	typ := reflect.TypeOf(UpdateManifest{})
	for _, want := range []struct{ name, json, cbor string }{
		{"Operations", "operations", "1,keyasint,omitempty"},
		{"FinalAction", "final_action", "2,keyasint"},
		{"TargetArch", "target_arch", "3,keyasint"},
		{"TargetBoard", "target_board", "4,keyasint"},
		{"Target", "target,omitempty", "5,keyasint,omitempty"},
	} {
		field, ok := typ.FieldByName(want.name)
		if !ok {
			t.Errorf("missing field %s", want.name)
			continue
		}
		if field.Tag.Get("json") != want.json || field.Tag.Get("cbor") != want.cbor {
			t.Errorf("%s: tags %s, want json:%q cbor:%q", want.name, field.Tag, want.json, want.cbor)
		}
		if want.name == "Target" && field.Type.Kind() != reflect.String {
			t.Errorf("Target type = %v, want string", field.Type)
		}
	}
	field, ok := reflect.TypeOf(SystemHeader{}).FieldByName("Target")
	if !ok || field.Tag.Get("json") != "target,omitempty" || field.Tag.Get("cbor") != "6,keyasint,omitempty" {
		t.Fatalf("SystemHeader.Target wire tags changed: %v", field)
	}
}

func TestUpdateManifestTargetWireCompatibility(t *testing.T) {
	// This is the deployed manifest shape before Target was added.
	type legacyManifest struct {
		Operations  []UpdateOperation `json:"operations" cbor:"1,keyasint,omitempty"`
		FinalAction string            `json:"final_action" cbor:"2,keyasint"`
		TargetArch  string            `json:"target_arch" cbor:"3,keyasint"`
		TargetBoard string            `json:"target_board" cbor:"4,keyasint"`
	}
	legacy := legacyManifest{
		Operations:  []UpdateOperation{{Component: "system", Version: "1"}},
		FinalAction: "reboot", TargetArch: "amd64", TargetBoard: "physical-board",
	}
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, codec := range []struct {
		name      string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		{"JSON", json.Marshal, json.Unmarshal},
		{"CBOR", canonical.Marshal, cbor.Unmarshal},
	} {
		t.Run(codec.name, func(t *testing.T) {
			oldWire, err := codec.marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			var decoded UpdateManifest
			if err := codec.unmarshal(oldWire, &decoded); err != nil {
				t.Fatal(err)
			}
			// Reflection lets this regression test fail before Target exists.
			field := reflect.ValueOf(&decoded).Elem().FieldByName("Target")
			if !field.IsValid() {
				t.Fatal("UpdateManifest.Target is missing")
			}
			if field.String() != "" {
				t.Fatalf("legacy target = %q, want empty", field.String())
			}
			newWire, err := codec.marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(oldWire, newWire) {
				t.Fatalf("empty target changed legacy wire: got %x, want %x", newWire, oldWire)
			}
			for _, target := range []string{"x86", "x86-nvidia"} {
				field.SetString(target)
				wire, err := codec.marshal(decoded)
				if err != nil {
					t.Fatal(err)
				}
				if codec.name == "JSON" {
					var fields map[string]json.RawMessage
					if err := json.Unmarshal(wire, &fields); err != nil {
						t.Fatal(err)
					}
					if string(fields["target"]) != `"`+target+`"` {
						t.Fatalf("JSON target missing/wrong: %s", wire)
					}
				} else {
					var fields map[int]cbor.RawMessage
					if err := cbor.Unmarshal(wire, &fields); err != nil {
						t.Fatal(err)
					}
					var got string
					if err := cbor.Unmarshal(fields[5], &got); err != nil || got != target {
						t.Fatalf("CBOR integer key 5 target = %q, err %v", got, err)
					}
				}
				var roundTrip UpdateManifest
				if err := codec.unmarshal(wire, &roundTrip); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(roundTrip, decoded) {
					t.Fatalf("round trip got %+v, want %+v", roundTrip, decoded)
				}
				var oldReader legacyManifest
				if err := codec.unmarshal(wire, &oldReader); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(oldReader, legacy) {
					t.Fatalf("old reader got %+v, want %+v", oldReader, legacy)
				}
			}
		})
	}
}
