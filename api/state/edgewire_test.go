package state

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sampleEdgeWire() *EdgeWire {
	t0 := time.Date(2026, 10, 16, 1, 2, 3, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	return &EdgeWire{MaxSessions: 16, RescueSlots: 4, Sessions: []EdgeWireSession{{
		SessionID: "ssh_abc", Kind: "rescue", Application: "ssh", Path: "direct",
		LocalCandidate: "host", RemoteCandidate: "srflx", LocalAddr: "10.0.0.2:5000", RemoteAddr: "203.0.113.9:6000",
		RTTMillis: 12.5, OpenStreams: 2, Flows: 1, BytesTx: 100, BytesRx: 200, StartedAt: t0, PathChangedAt: &t1,
	}}}
}

func TestEdgeWireRoundTrip(t *testing.T) {
	in := DeviceState{DeviceID: "d1", EdgeWire: sampleEdgeWire()}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo DeviceState
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.EdgeWire, jo.EdgeWire) {
		t.Fatalf("json mismatch:\n%+v\n%+v", in.EdgeWire, jo.EdgeWire)
	}
}

func TestEdgeWireJSONShape(t *testing.T) {
	b, _ := json.Marshal(DeviceState{})
	if strings.Contains(string(b), "edgewire") {
		t.Fatalf("nil EdgeWire must be omitted: %s", b)
	}
	b, _ = json.Marshal(DeviceState{EdgeWire: &EdgeWire{MaxSessions: 16, RescueSlots: 4}})
	if !strings.Contains(string(b), `"edgewire":{"maxSessions":16,"rescueSlots":4,"sessions":[]}`) {
		t.Fatalf("idle EdgeWire must carry an empty list: %s", b)
	}
}
