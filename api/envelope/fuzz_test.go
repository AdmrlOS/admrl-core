package envelope

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzParseIssuer(f *testing.F) {
	f.Add(mustJSON(f, testIssuer(newKeypair(f, "env-test-1"))))
	f.Add([]byte(goldenCert))
	f.Add([]byte(`{"a":{"b":[{"c":1,"c":2}]}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := ParseIssuer(in)
		if err != nil {
			return
		}
		// Whatever parses re-encodes to a document that parses the same.
		out, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseIssuer(out)
		if err != nil || again.KID != c.KID || again.Serial != c.Serial || !again.NotAfter.Equal(c.NotAfter) {
			t.Fatalf("re-parse: %v (%s)", err, out)
		}
	})
}

func FuzzHeader(f *testing.F) {
	k := newKeypair(f, "env-test-1")
	f.Add(EncodeHeader(sealStatement(f, k, pushStatement())))
	f.Add("")
	f.Add("AQ==")
	f.Fuzz(func(t *testing.T, h string) {
		b, err := DecodeHeader(h)
		if err != nil {
			return
		}
		if EncodeHeader(b) != h {
			t.Fatalf("not canonical: %q", h)
		}
		e, err := Parse(b)
		if err != nil {
			return
		}
		if _, err := Encode(e); err != nil {
			t.Fatalf("parsed envelope does not encode: %v", err)
		}
	})
}

// FuzzOpen feeds arbitrary envelopes, statements and enveloped replies to
// the decoders and Open: no panic, and only the sealed envelope opens.
func FuzzOpen(f *testing.F) {
	k := newKeypair(f, "env-test-1")
	iss := testIssuer(k)
	push := sealStatement(f, k, pushStatement())
	st, _ := Parse(push)
	reply, _ := EncodeEnveloped(&Enveloped{Body: testBody, Envelope: push})
	f.Add(push)
	f.Add(st.Statement)
	f.Add(reply)
	f.Fuzz(func(t *testing.T, in []byte) {
		if s, err := ParseStatement(in); err == nil {
			if b, err := EncodeStatement(s); err != nil || !bytes.Equal(b, in) {
				t.Fatalf("statement round trip: %v", err)
			}
		}
		if e, err := ParseEnveloped(in); err == nil && len(e.Body) == 0 {
			t.Fatal("empty body accepted")
		}
		got, err := Open(in, iss, nil, "cmd.dev-1.desired", "dev-1", testBody, nil, t0, true)
		if err == nil && !bytes.Equal(in, push) {
			// Another encoding of the same signed statement may open; its
			// statement must be the sealed one.
			if want, _ := ParseStatement(st.Statement); got.Subject != want.Subject || !bytes.Equal(got.Nonce, want.Nonce) {
				t.Fatalf("forged envelope opened: %x", in)
			}
		}
	})
}
