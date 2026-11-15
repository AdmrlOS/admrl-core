package container

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestEdgeWireLANConfigRoundTrip(t *testing.T) {
	off := false
	in := EdgeWireConfiguration{
		Services: []EdgeWireService{{Name: "web", Protocol: "tcp", Port: 80, LAN: true}, {Name: "db", Protocol: "tcp", Port: 5432}},
		LAN:      &EdgeWireLAN{Enabled: true, Port: 47741, MaxSessions: 4, Advertise: &off},
	}
	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co EdgeWireConfiguration
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo EdgeWireConfiguration
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, co) || !reflect.DeepEqual(in, jo) {
		t.Fatalf("round trip mismatch:\n%+v\n%+v\n%+v", in, co, jo)
	}
}

// A configuration without LAN encodes byte-identically to the pre-LAN
// struct, so agents and backends without this change see no difference.
func TestEdgeWireLANAbsentUnchanged(t *testing.T) {
	type oldService struct {
		Name     string `cbor:"1,keyasint,omitempty,omitzero"`
		Protocol string `cbor:"2,keyasint,omitempty,omitzero"`
		Port     uint16 `cbor:"3,keyasint,omitempty,omitzero"`
		Service  string `cbor:"4,keyasint,omitempty,omitzero"`
	}
	type oldConfig struct {
		Services []oldService `cbor:"1,keyasint,omitempty,omitzero"`
	}
	nb, err := cbor.Marshal(EdgeWireConfiguration{Services: []EdgeWireService{{Name: "web", Protocol: "tcp", Port: 80}}})
	if err != nil {
		t.Fatal(err)
	}
	ob, err := cbor.Marshal(oldConfig{Services: []oldService{{Name: "web", Protocol: "tcp", Port: 80}}})
	if err != nil {
		t.Fatal(err)
	}
	if string(nb) != string(ob) {
		t.Fatalf("encoding changed: %x vs %x", nb, ob)
	}
	// An old decoder ignores the new keys.
	lb, err := cbor.Marshal(EdgeWireConfiguration{Services: []EdgeWireService{{Name: "web", Protocol: "tcp", Port: 80, LAN: true}}, LAN: &EdgeWireLAN{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	var old oldConfig
	if err := cbor.Unmarshal(lb, &old); err != nil || len(old.Services) != 1 || old.Services[0].Name != "web" {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
}
