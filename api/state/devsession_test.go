package state

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func TestDevSessionRoundTrip(t *testing.T) {
	in := DeviceState{
		DeviceID: "d1",
		DevSession: &DevSession{
			ID: "dv_0123456789abcdef0123", User: "dan",
			Since:   time.Date(2026, 10, 22, 3, 0, 0, 0, time.UTC),
			Expires: time.Date(2026, 10, 22, 7, 0, 0, 0, time.UTC),
			Mounts:  []string{"/opt/app", "/etc/app"}, Image: "ghcr.io/acme/app:dev",
		},
		Runtime: &WorkloadRuntime{HeldBy: "dev", ParkedVersion: 12},
	}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo DeviceState
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	check(t, "json", in, jo)

	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co DeviceState
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	check(t, "cbor", in, co)
}

func check(t *testing.T, name string, want, got DeviceState) {
	t.Helper()
	if !want.DevSession.Since.Equal(got.DevSession.Since) || !want.DevSession.Expires.Equal(got.DevSession.Expires) {
		t.Fatalf("%s: times differ: %+v", name, got.DevSession)
	}
	g := *got.DevSession
	g.Since, g.Expires = want.DevSession.Since, want.DevSession.Expires
	if !reflect.DeepEqual(g, *want.DevSession) {
		t.Fatalf("%s: DevSession %+v, want %+v", name, g, *want.DevSession)
	}
	if got.Runtime == nil || got.Runtime.HeldBy != "dev" || got.Runtime.ParkedVersion != 12 {
		t.Fatalf("%s: runtime %+v", name, got.Runtime)
	}
}

func TestDevSessionKeys(t *testing.T) {
	// Keys are wire contract: pin the new ones.
	b, err := cbor.Marshal(WorkloadRuntime{HeldBy: "dev", ParkedVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m[12] != "dev" || m[13] != uint64(3) {
		t.Fatalf("workload runtime keys: %v", m)
	}
	b, _ = cbor.Marshal(DeviceState{DevSession: &DevSession{ID: "x"}})
	m = nil
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[23]; !ok {
		t.Fatalf("DevSession not at key 23: %v", m)
	}
}

func TestDevSessionOmitted(t *testing.T) {
	b, _ := json.Marshal(DeviceState{})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, ok := m["devSession"]; ok {
		t.Fatal("devSession should be omitted when nil")
	}
}
