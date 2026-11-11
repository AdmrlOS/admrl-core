package updates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"github.com/fxamacker/cbor/v2"
	"os"
	"reflect"
	"strings"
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

func TestBoardDispatchZeroTupleRoundTrips(t *testing.T) {
	for name, in := range map[string]BoardDispatch{"zero": {}, "one-slot": {B: BoardDispatchTuple{}}} {
		j, e := json.Marshal(in)
		if e != nil {
			t.Fatal(e)
		}
		var got BoardDispatch
		if e = json.Unmarshal(j, &got); e != nil {
			t.Fatalf("%s json: %v (%s)", name, e, j)
		}
		c, _ := cbor.Marshal(in)
		var gc BoardDispatch
		if e = cbor.Unmarshal(c, &gc); e != nil {
			t.Fatal(e)
		}
		if !reflect.DeepEqual(got, gc) || !reflect.DeepEqual(got, BoardDispatch{}) {
			t.Fatalf("%s: json %+v cbor %+v", name, got, gc)
		}
	}
	raw, e := os.ReadFile("testdata/board-dispatch-artifact.json")
	if e != nil {
		t.Fatal(e)
	}
	var a BoardArtifact
	if e = json.Unmarshal(raw, &a); e != nil {
		t.Fatal(e)
	}
	mixed := BoardDispatch{A: *a.Dispatch}
	j, _ := json.Marshal(mixed)
	var got BoardDispatch
	if e = json.Unmarshal(j, &got); e != nil || !bytes.Equal(got.A.Statement(), a.Dispatch.Statement()) || got.B.Signature != nil || got.B.BoardID != "" {
		t.Fatalf("mixed: %v %+v", e, got)
	}
}

func TestBoardDispatchZeroTupleStillStrict(t *testing.T) {
	zero, _ := json.Marshal(BoardDispatchTuple{})
	for name, bad := range map[string]string{
		"partial":        strings.Replace(string(zero), `"board_id":""`, `"board_id":"x"`, 1),
		"null other":     strings.Replace(string(zero), `"board_id":""`, `"board_id":null`, 1),
		"null selector":  strings.Replace(string(zero), `"selector":{`, `"selector":null,"x":{`, 1),
		"empty sig":      strings.Replace(string(zero), `"signature":null`, `"signature":""`, 1),
		"missing key":    strings.Replace(string(zero), `"key_id":"",`, ``, 1),
		"null all":       `null`,
		"selector extra": strings.Replace(string(zero), `"url":""`, `"url":"https://x/y"`, 1),
	} {
		var d BoardDispatchTuple
		if json.Unmarshal([]byte(bad), &d) == nil {
			t.Fatalf("%s accepted: %s", name, bad)
		}
	}
}
