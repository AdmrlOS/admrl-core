package desired

import (
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// oldBundle is the pre-BundleFirst wire shape (keys 1-11 only).
type oldBundle struct {
	Generation int64  `cbor:"1,keyasint,omitempty"`
	Revision   string `cbor:"2,keyasint,omitempty"`
}

func TestBundleFirstOldShapeDecodes(t *testing.T) {
	raw, err := cbor.Marshal(Bundle{Generation: 4, Revision: "r", BundleFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	var old oldBundle
	if err := cbor.Unmarshal(raw, &old); err != nil || old.Generation != 4 || old.Revision != "r" {
		t.Fatalf("old decoder: %+v %v", old, err)
	}
	raw, _ = cbor.Marshal(oldBundle{Generation: 4, Revision: "r"})
	var b Bundle
	if err := cbor.Unmarshal(raw, &b); err != nil || b.BundleFirst || b.Generation != 4 {
		t.Fatalf("new decoder on old payload: %+v %v", b, err)
	}
	j, _ := json.Marshal(Bundle{})
	if string(j) != "" && json.Valid(j) && containsKey(j, "bundleFirst") {
		t.Fatalf("false flag must be omitted: %s", j)
	}
	j, _ = json.Marshal(Bundle{BundleFirst: true})
	if !containsKey(j, "bundleFirst") {
		t.Fatalf("flag missing: %s", j)
	}
}

func containsKey(j []byte, k string) bool {
	var m map[string]any
	_ = json.Unmarshal(j, &m)
	_, ok := m[k]
	return ok
}
