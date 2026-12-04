package identity

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func FuzzParseBindPayloadV2(f *testing.F) {
	k := fixture(f)
	f.Add(BindPayload{HostID: k.hostID, Nonce: k.nonce, Key: k.new87.pub(), Timestamp: k.ts}.Bytes())
	f.Add([]byte("a:b:c:d:e:f"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := ParseBindPayloadV2(in)
		if err != nil {
			return
		}
		// Whatever parses is canonical: it rebuilds to the same bytes.
		if !bytes.Equal(p.Bytes(), in) {
			t.Fatalf("not canonical: %q", in)
		}
	})
}

func FuzzPublicKey(f *testing.F) {
	k := fixture(f)
	c, _ := cbor.Marshal(k.new87.pub())
	j, _ := json.Marshal(k.new87.pub())
	f.Add(c, j)
	f.Add([]byte{0xa0}, []byte(`{}`))
	f.Fuzz(func(t *testing.T, cb, js []byte) {
		var a, b PublicKey
		if cbor.Unmarshal(cb, &a) == nil {
			if a.Validate() != nil {
				t.Fatal("cbor accepted an invalid key")
			}
			out, err := cbor.Marshal(a)
			if err != nil || cbor.Unmarshal(out, &b) != nil || !a.Equal(b) {
				t.Fatalf("cbor re-encode: %v", err)
			}
		}
		if json.Unmarshal(js, &a) == nil {
			if a.Validate() != nil {
				t.Fatal("json accepted an invalid key")
			}
			out, err := json.Marshal(a)
			if err != nil || json.Unmarshal(out, &b) != nil || !a.Equal(b) {
				t.Fatalf("json re-encode: %v", err)
			}
		}
	})
}
