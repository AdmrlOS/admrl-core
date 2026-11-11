package updates

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// legacySystemHeader is SystemHeader before BoardID/BoardRevision.
type legacySystemHeader struct {
	Architecture string `json:"architecture" cbor:"1,keyasint"`
	DeviceID     string `json:"device_id,omitempty" cbor:"2,keyasint,omitempty"`
	Board        string `json:"board" cbor:"3,keyasint"`
	Model        string `json:"model,omitempty" cbor:"4,keyasint,omitempty"`
	HardwareRev  string `json:"hardware_rev,omitempty" cbor:"5,keyasint,omitempty"`
	Target       string `json:"target,omitempty" cbor:"6,keyasint,omitempty"`
	TargetAware  bool   `json:"target_aware,omitempty" cbor:"7,keyasint,omitempty"`
}

func TestSystemHeaderBoardID(t *testing.T) {
	want := SystemHeader{Architecture: "arm64", Board: "NVIDIA Jetson", Target: "tegra-t234", BoardID: "seeed-j4012", BoardRevision: 3}
	j, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `{"architecture":"arm64","board":"NVIDIA Jetson","target":"tegra-t234","board_id":"seeed-j4012","board_revision":3}`
	if string(j) != wantJSON {
		t.Fatalf("json %s", j)
	}
	var got SystemHeader
	if err := json.Unmarshal(j, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %+v", err, got)
	}
	c, err := cbor.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(c, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[8]; !ok {
		t.Fatal("key 8 missing")
	}
	if _, ok := keys[9]; !ok {
		t.Fatal("key 9 missing")
	}
	got = SystemHeader{}
	if err := cbor.Unmarshal(c, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %+v", err, got)
	}
	// New payloads decode into the old shape.
	var old legacySystemHeader
	if err := cbor.Unmarshal(c, &old); err != nil || old.Board != "NVIDIA Jetson" || old.Target != "tegra-t234" {
		t.Fatalf("%v %+v", err, old)
	}
}

func TestSystemHeaderBoardIDOmittedIsLegacyEncoding(t *testing.T) {
	legacy := legacySystemHeader{Architecture: "amd64", DeviceID: "d", Board: "b", Model: "m", HardwareRev: "1", Target: "x86", TargetAware: true}
	cur := SystemHeader{Architecture: "amd64", DeviceID: "d", Board: "b", Model: "m", HardwareRev: "1", Target: "x86", TargetAware: true}
	lc, _ := cbor.Marshal(legacy)
	nc, _ := cbor.Marshal(cur)
	if hex.EncodeToString(lc) != hex.EncodeToString(nc) {
		t.Fatalf("cbor drift: %x vs %x", lc, nc)
	}
	lj, _ := json.Marshal(legacy)
	nj, _ := json.Marshal(cur)
	if string(lj) != string(nj) {
		t.Fatalf("json drift: %s vs %s", lj, nj)
	}
	// Golden bytes for the minimal header.
	b, _ := cbor.Marshal(SystemHeader{Architecture: "arm64", Board: "b"})
	if hex.EncodeToString(b) != "a2016561726d3634036162" {
		t.Fatalf("%x", b)
	}
	var got SystemHeader
	if err := cbor.Unmarshal(lc, &got); err != nil || got.BoardID != "" || got.BoardRevision != 0 || got.Target != "x86" {
		t.Fatalf("%v %+v", err, got)
	}
}
