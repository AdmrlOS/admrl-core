package desired

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/device"
)

// legacySystemSpec is SystemSpec before Board (keys 1-5, 7-9; 6 is the retired
// Timezone and must never be reused).
type legacySystemSpec struct {
	PowerMode       string        `json:"powerMode,omitempty" cbor:"1,keyasint,omitempty"`
	Updates         *UpdatesSpec  `json:"updates,omitempty" cbor:"2,keyasint,omitempty"`
	DiagnosticsMode *bool         `json:"diagnosticsMode,omitempty" cbor:"3,keyasint,omitempty"`
	Bluetooth       string        `json:"bluetooth,omitempty" cbor:"4,keyasint,omitempty"`
	Hostname        string        `json:"hostname,omitempty" cbor:"5,keyasint,omitempty"`
	Policy          *DevicePolicy `json:"policy,omitempty" cbor:"7,keyasint,omitempty"`
	SSH             *SSHAccess    `json:"ssh,omitempty" cbor:"8,keyasint,omitempty"`
	USB             *USBPolicy    `json:"usb,omitempty" cbor:"9,keyasint,omitempty"`
}

func TestSystemSpecBoard(t *testing.T) {
	want := SystemSpec{Hostname: "h", Board: &device.BoardAssignment{BoardID: "seeed-j4012", Revision: 1, Source: "staff", Compatible: "seeed,j4012"}}
	j, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `{"hostname":"h","board":{"boardId":"seeed-j4012","revision":1,"source":"staff","compatible":"seeed,j4012"}}`
	if string(j) != wantJSON {
		t.Fatalf("json %s", j)
	}
	var jg SystemSpec
	if err := json.Unmarshal(j, &jg); err != nil || !reflect.DeepEqual(jg, want) {
		t.Fatalf("%v %+v", err, jg)
	}
	c, err := cbor.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(c, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[10]; !ok {
		t.Fatal("cbor key 10 missing")
	}
	if _, ok := keys[6]; ok {
		t.Fatal("retired key 6 present")
	}
	var cg SystemSpec
	if err := cbor.Unmarshal(c, &cg); err != nil || !reflect.DeepEqual(cg, want) {
		t.Fatalf("%v %+v", err, cg)
	}
	var old legacySystemSpec
	if err := cbor.Unmarshal(c, &old); err != nil || old.Hostname != "h" {
		t.Fatalf("%v %+v", err, old)
	}
}

func TestSystemSpecBoardNilIsLegacyEncoding(t *testing.T) {
	dm := true
	legacy := legacySystemSpec{PowerMode: "p", Updates: &UpdatesSpec{Channel: "c", Paused: true}, DiagnosticsMode: &dm, Bluetooth: "off", Hostname: "h", USB: &USBPolicy{}}
	cur := SystemSpec{PowerMode: "p", Updates: &UpdatesSpec{Channel: "c", Paused: true}, DiagnosticsMode: &dm, Bluetooth: "off", Hostname: "h", USB: &USBPolicy{}}
	lc, _ := cbor.Marshal(legacy)
	nc, _ := cbor.Marshal(cur)
	if !bytes.Equal(lc, nc) {
		t.Fatalf("cbor drift: %x vs %x", lc, nc)
	}
	lj, _ := json.Marshal(legacy)
	nj, _ := json.Marshal(cur)
	if !bytes.Equal(lj, nj) {
		t.Fatalf("json drift: %s vs %s", lj, nj)
	}
	// Golden: SystemSpec{Hostname:"h"} is a1 05 61 68.
	b, _ := cbor.Marshal(SystemSpec{Hostname: "h"})
	if hex.EncodeToString(b) != "a1056168" {
		t.Fatalf("%x", b)
	}
	var got SystemSpec
	if err := cbor.Unmarshal(b, &got); err != nil || got.Board != nil || got.Hostname != "h" {
		t.Fatalf("%v %+v", err, got)
	}
}
