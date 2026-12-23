package device

import (
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestParseControlRefusal(t *testing.T) {
	want := ControlRefusal{Status: ControlRefused, Reason: ReasonWorkloadHold, Detail: "nav: mission in progress"}
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ParseControlRefusal(b); !ok || got != want {
		t.Fatalf("got %+v %v", got, ok)
	}
	for _, reply := range []string{"", "ok", "org-control refused: expired", "{}", `{"status":"ok","reason":"x"}`, `{"status":"refused"}`, `"refused"`, "null"} {
		if r, ok := ParseControlRefusal([]byte(reply)); ok || r != (ControlRefusal{}) {
			t.Errorf("%q read as a refusal: %+v", reply, r)
		}
	}
}

// Force is a new key: an unforced rollback keeps the bytes agents know.
func TestRollbackForceWire(t *testing.T) {
	keys := func(o RollbackOptions) map[int]any {
		b, err := cbor.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		var m map[int]any
		if err := cbor.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := keys(RollbackOptions{Component: RollbackRootfs}); len(m) != 1 {
		t.Errorf("unforced: %v", m)
	}
	if m := keys(RollbackOptions{Component: RollbackRootfs, Force: true}); m[3] != true {
		t.Errorf("forced: %v", m)
	}
}
