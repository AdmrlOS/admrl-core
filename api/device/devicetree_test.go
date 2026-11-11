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

// legacyBoardAssignment is BoardAssignment before Compatible (keys 1-3).
type legacyBoardAssignment struct {
	BoardID  string `json:"boardId" cbor:"1,keyasint,omitempty"`
	Revision uint32 `json:"revision,omitempty" cbor:"2,keyasint,omitempty"`
	Source   string `json:"source,omitempty" cbor:"3,keyasint,omitempty"`
}

func TestBoardAssignmentCompatible(t *testing.T) {
	want := BoardAssignment{BoardID: "seeed-j4012", Revision: 1, Source: "staff", Compatible: "seeed,j4012"}
	j, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != `{"boardId":"seeed-j4012","revision":1,"source":"staff","compatible":"seeed,j4012"}` {
		t.Fatalf("json %s", j)
	}
	var jg BoardAssignment
	if err := json.Unmarshal(j, &jg); err != nil || jg != want {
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
	if _, ok := keys[4]; !ok || len(keys) != 4 {
		t.Fatalf("keys %v", keys)
	}
	var cg BoardAssignment
	if err := cbor.Unmarshal(c, &cg); err != nil || cg != want {
		t.Fatalf("%v %+v", err, cg)
	}
	var old legacyBoardAssignment
	if err := cbor.Unmarshal(c, &old); err != nil || old.BoardID != "seeed-j4012" || old.Revision != 1 || old.Source != "staff" {
		t.Fatalf("%v %+v", err, old)
	}
	// Compatible empty: byte-identical to the old shape.
	lc, _ := cbor.Marshal(legacyBoardAssignment{BoardID: "x", Revision: 2, Source: "provisioning"})
	nc, _ := cbor.Marshal(BoardAssignment{BoardID: "x", Revision: 2, Source: "provisioning"})
	if !bytes.Equal(lc, nc) {
		t.Fatalf("cbor drift: %x vs %x", lc, nc)
	}
	lj, _ := json.Marshal(legacyBoardAssignment{BoardID: "x", Revision: 2, Source: "provisioning"})
	nj, _ := json.Marshal(BoardAssignment{BoardID: "x", Revision: 2, Source: "provisioning"})
	if !bytes.Equal(lj, nj) {
		t.Fatalf("json drift: %s vs %s", lj, nj)
	}
}
