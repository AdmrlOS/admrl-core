package desired

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/container"
)

func TestProtocolAndSectionConstants(t *testing.T) {
	if Protocol != 1 || ProtocolServices != 2 {
		t.Fatalf("Protocol = %d, ProtocolServices = %d, want 1 and 2", Protocol, ProtocolServices)
	}
	if SectionServices != "services" {
		t.Fatalf("SectionServices = %q", SectionServices)
	}
}

func TestBundleServicesKey(t *testing.T) {
	b, err := cbor.Marshal(Bundle{Services: &container.ServiceSet{Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m[13] == nil {
		t.Fatalf("Bundle.Services not at key 13: %v", m)
	}
	b, _ = cbor.Marshal(Bundle{})
	m = nil
	_ = cbor.Unmarshal(b, &m)
	if _, ok := m[13]; ok {
		t.Fatal("nil Services must be omitted")
	}
}

func TestBundleServicesRoundTrip(t *testing.T) {
	in := Bundle{
		Generation: 5,
		Revision:   "rev",
		Sections:   map[string]string{SectionServices: "h1", "service:web": "h2"},
		Services: &container.ServiceSet{
			ConfigurationName: "shop", Version: 2,
			Services: []container.Service{
				{Name: "db", Image: "postgres:16"},
				{Name: "web", Image: "web:1", DependsOn: []container.Dependency{{Service: "db"}}, Ports: []container.Port{{Port: 8080, HostPort: 80}}},
			},
		},
	}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo Bundle
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, jo) {
		t.Fatalf("json round trip:\n got %+v\nwant %+v", jo, in)
	}
	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co Bundle
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	co.RenderedAt = in.RenderedAt
	if !reflect.DeepEqual(in.Services, co.Services) || co.Sections[SectionServices] != "h1" {
		t.Fatalf("cbor round trip: %+v", co)
	}
}

// A protocol-1 agent decodes a bundle carrying Services and ignores key 13.
func TestBundleDecodeCompat(t *testing.T) {
	type oldBundle struct {
		Generation int64             `cbor:"1,keyasint,omitempty"`
		Revision   string            `cbor:"2,keyasint,omitempty"`
		Sections   map[string]string `cbor:"11,keyasint,omitempty"`
	}
	b, _ := cbor.Marshal(Bundle{Generation: 3, Revision: "r", Sections: map[string]string{"services": "h"},
		Services: &container.ServiceSet{Version: 1}})
	var o oldBundle
	if err := cbor.Unmarshal(b, &o); err != nil || o.Generation != 3 || o.Revision != "r" || o.Sections["services"] != "h" {
		t.Fatalf("old bundle: %+v %v", o, err)
	}
	b, _ = cbor.Marshal(oldBundle{Generation: 3})
	var n Bundle
	if err := cbor.Unmarshal(b, &n); err != nil || n.Services != nil {
		t.Fatalf("new bundle on old payload: %+v %v", n, err)
	}
}
