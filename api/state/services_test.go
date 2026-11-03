package state

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func cborKeyMap(t *testing.T, v any) map[int]any {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestServiceKeys pins the multi-service CBOR keys: they are wire contract.
func TestServiceKeys(t *testing.T) {
	m := cborKeyMap(t, WorkloadRuntime{Services: []ServiceRuntime{{Name: "web"}}})
	if m[14] == nil {
		t.Fatalf("WorkloadRuntime.Services not at key 14: %v", m)
	}
	m = cborKeyMap(t, DevSession{Service: "web"})
	if m[6] != "web" {
		t.Fatalf("DevSession.Service not at key 6: %v", m)
	}
	code := 1
	m = cborKeyMap(t, ServiceRuntime{
		Name: "n", ContainerID: "c", PID: 2, ExitCode: &code, OOMKilled: true, ImageDigest: "d",
		CrunState: "running", FailureCount: 3, IP: "10.10.0.2",
	})
	for k := 1; k <= 9; k++ {
		if _, ok := m[k]; !ok {
			t.Errorf("ServiceRuntime key %d missing: %v", k, m)
		}
	}
	if len(m) != 9 {
		t.Errorf("ServiceRuntime has %d keys, want 9: %v", len(m), m)
	}
	if m[1] != "n" || m[2] != "c" || m[9] != "10.10.0.2" {
		t.Errorf("ServiceRuntime key order: %v", m)
	}
}

func TestServiceRuntimeRoundTrip(t *testing.T) {
	code := 137
	in := DeviceState{
		DeviceID: "d1",
		Runtime: &WorkloadRuntime{
			ContainerID: "default-web",
			Services: []ServiceRuntime{
				{Name: "web", ContainerID: "default-web", PID: 10, CrunState: "running", IP: "10.10.0.2"},
				{Name: "db", ContainerID: "default-db", ExitCode: &code, OOMKilled: true, FailureCount: 2, ImageDigest: "sha256:abc"},
			},
		},
		DevSession: &DevSession{ID: "dv_1", Service: "web"},
	}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo DeviceState
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Runtime, jo.Runtime) || jo.DevSession.Service != "web" {
		t.Fatalf("json round trip: %+v", jo)
	}
	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co DeviceState
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Runtime, co.Runtime) || co.DevSession.Service != "web" {
		t.Fatalf("cbor round trip: %+v", co)
	}
}

// An agent that predates Services must still decode a payload that carries it.
func TestWorkloadRuntimeDecodeCompat(t *testing.T) {
	type oldRuntime struct {
		ContainerID string `cbor:"1,keyasint,omitempty"`
		PID         int    `cbor:"2,keyasint,omitempty"`
		HeldBy      string `cbor:"12,keyasint,omitempty"`
	}
	b, _ := cbor.Marshal(WorkloadRuntime{ContainerID: "c", PID: 4, HeldBy: "dev", Services: []ServiceRuntime{{Name: "web"}}})
	var o oldRuntime
	if err := cbor.Unmarshal(b, &o); err != nil || o != (oldRuntime{ContainerID: "c", PID: 4, HeldBy: "dev"}) {
		t.Fatalf("old runtime: %+v %v", o, err)
	}
	b, _ = cbor.Marshal(oldRuntime{ContainerID: "c"})
	var n WorkloadRuntime
	if err := cbor.Unmarshal(b, &n); err != nil || n.Services != nil || n.ContainerID != "c" {
		t.Fatalf("new runtime on old payload: %+v %v", n, err)
	}
}

func TestServicesOmittedWhenEmpty(t *testing.T) {
	b, _ := json.Marshal(WorkloadRuntime{})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, ok := m["services"]; ok {
		t.Fatal("services must be omitted when nil")
	}
	b, _ = json.Marshal(DevSession{})
	m = nil
	_ = json.Unmarshal(b, &m)
	if _, ok := m["service"]; ok {
		t.Fatal("service must be omitted when empty")
	}
}
