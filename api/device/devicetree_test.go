package device

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestDeviceTreeBoardRoundTrip(t *testing.T) {
	in := Specification{
		BootSlot: "a",
		DeviceTree: &DeviceTree{
			Model:         "NVIDIA Jetson Orin NX",
			Compatible:    []string{"seeed,j4012", "nvidia,p3767-0000", "nvidia,tegra234"},
			SHA256:        "00ff",
			BoardID:       "seeed-j4012",
			BoardRevision: 2,
			BaseRelease:   "36.4.3",
		},
		Board: &BoardAssignment{BoardID: "seeed-j4012", Revision: 1, Source: "provisioning"},
	}
	j, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"deviceTree":{`, `"boardId":"seeed-j4012"`, `"boardRevision":2`, `"baseRelease":"36.4.3"`, `"board":{`, `"source":"provisioning"`} {
		if !bytes.Contains(j, []byte(k)) {
			t.Fatalf("json missing %s: %s", k, j)
		}
	}
	var jout Specification
	if err := json.Unmarshal(j, &jout); err != nil || !reflect.DeepEqual(in, jout) {
		t.Fatalf("json: %v %+v", err, jout)
	}
	c, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(c, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[20]; !ok {
		t.Fatal("cbor key 20 (deviceTree) missing")
	}
	if _, ok := keys[21]; !ok {
		t.Fatal("cbor key 21 (board) missing")
	}
	var cout Specification
	if err := cbor.Unmarshal(c, &cout); err != nil || !reflect.DeepEqual(in, cout) {
		t.Fatalf("cbor: %v %+v", err, cout)
	}
}

// legacySpec is the pre-board-identity shape a deployed backend decodes into.
type legacySpec struct {
	BootSlot   string      `json:"bootSlot,omitempty" cbor:"16,keyasint,omitempty"`
	Partitions []Partition `json:"partitions,omitempty" cbor:"19,keyasint,omitempty"`
}

func TestDeviceTreeBoardLegacyEncodingUnchanged(t *testing.T) {
	// Golden: Specification{BootSlot: "a"} before DeviceTree/Board existed.
	const goldenCBOR = "a1106161"
	const goldenJSON = `{"bootSlot":"a"}`
	spec := Specification{BootSlot: "a"}
	c, err := cbor.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(c) != goldenCBOR {
		t.Fatalf("cbor %x, want %s", c, goldenCBOR)
	}
	j, _ := json.Marshal(spec)
	if string(j) != goldenJSON {
		t.Fatalf("json %s, want %s", j, goldenJSON)
	}
	// Old bytes decode with the new fields nil.
	gold, _ := hex.DecodeString(goldenCBOR)
	var got Specification
	if err := cbor.Unmarshal(gold, &got); err != nil || got.DeviceTree != nil || got.Board != nil || got.BootSlot != "a" {
		t.Fatalf("%v %+v", err, got)
	}
	// Empty sub-structs stay compact; BoardAssignment always carries boardId in JSON.
	if b, _ := json.Marshal(DeviceTree{}); string(b) != `{}` {
		t.Fatal(string(b))
	}
	if b, _ := json.Marshal(BoardAssignment{}); string(b) != `{"boardId":""}` {
		t.Fatal(string(b))
	}
	if b, _ := cbor.Marshal(BoardAssignment{}); hex.EncodeToString(b) != "a0" {
		t.Fatalf("%x", b)
	}
	// A new payload decodes into the old shape (unknown keys ignored).
	full, _ := cbor.Marshal(Specification{BootSlot: "b", DeviceTree: &DeviceTree{BoardID: "x"}, Board: &BoardAssignment{BoardID: "x"}})
	var old legacySpec
	if err := cbor.Unmarshal(full, &old); err != nil || old.BootSlot != "b" {
		t.Fatalf("%v %+v", err, old)
	}
}
