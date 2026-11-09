package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"github.com/fxamacker/cbor/v2"
	"os"
	"testing"
)

func TestAdoptedDispatchActualProducer(t *testing.T) {
	raw, e := os.ReadFile("testdata/board-dispatch-artifact.json")
	if e != nil {
		t.Fatal(e)
	}
	var a BoardArtifact
	if e = json.Unmarshal(raw, &a); e != nil {
		t.Fatal(e)
	}
	pub, e := os.ReadFile("testdata/board-dispatch-app.pub")
	if e != nil {
		t.Fatal(e)
	}
	if !ed25519.Verify(pub, a.Statement(), a.Signature) {
		t.Fatal("actual BSP application signature")
	}
	d := a.Dispatch
	if e = d.Bind(&a); e != nil {
		t.Fatal(e)
	}
	if e = d.Verify(map[string]ed25519.PublicKey{d.KeyID: pub}); e != nil {
		t.Fatal(e)
	}
	for _, codec := range []string{"json", "cbor"} {
		var got BoardArtifact
		var b []byte
		if codec == "json" {
			b, e = json.Marshal(a)
			if e == nil {
				e = json.Unmarshal(b, &got)
			}
		} else {
			b, e = cbor.Marshal(a)
			if e == nil {
				e = cbor.Unmarshal(b, &got)
			}
		}
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(got.Dispatch.Statement(), d.Statement()) {
			t.Fatal("codec statement drift")
		}
	}
	before := a.Statement()
	a.Dispatch = nil
	if !bytes.Equal(before, a.Statement()) {
		t.Fatal("changed existing v2 signed bytes")
	}
	for _, mutate := range []func(*BoardDispatchTuple){func(d *BoardDispatchTuple) { d.BaseRelease = "old-original" }, func(d *BoardDispatchTuple) { d.Selector.SHA256 = d.DTBSHA256 }, func(d *BoardDispatchTuple) { d.RelativeDTBPath = "legacy.dtb" }, func(d *BoardDispatchTuple) { d.Signature[0] ^= 1 }} {
		c := d.Clone()
		mutate(c)
		if c.Verify(map[string]ed25519.PublicKey{c.KeyID: pub}) == nil {
			t.Fatal("tampered catalog accepted")
		}
	}
	b, _ := json.Marshal(d)
	for _, bad := range [][]byte{bytes.Replace(b, []byte(`"board_id"`), []byte(`"BOARD_ID"`), 1), bytes.Replace(b, []byte(`"revision":1`), []byte(`"revision":1,"revision":1`), 1), bytes.Replace(b, []byte(`"selector":`), []byte(`"unknown":`), 1)} {
		var d BoardDispatchTuple
		if json.Unmarshal(bad, &d) == nil {
			t.Fatal("open/duplicate schema")
		}
	}
}
