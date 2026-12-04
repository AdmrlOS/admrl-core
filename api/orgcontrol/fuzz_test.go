package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

// Whatever parses is canonical: encoding it again gives the input.

func FuzzParseKeySet(f *testing.F) {
	f.Add(mustEncode(f, EncodeKeySet, keySetV1(f)))
	f.Add([]byte(`{"schema":"admiral.org-control/v1","org":"o","version":1,"threshold":1,"signers":[],"enforce":"observe","not_before":"2026-12-05T00:00:00Z"}`))
	f.Add([]byte(`{"a":{"b":[{"c":1,"c":2}]}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := ParseKeySet(in)
		if err != nil {
			return
		}
		out, err := EncodeKeySet(s)
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

func FuzzParseDelegation(f *testing.F) {
	f.Add(mustEncode(f, EncodeDelegation, testDelegation(f)))
	f.Add([]byte(`{"schema":"admiral.org-delegation/v1","id":"00112233445566778899aabbccddeeff","classes":["config"],"scope":["*"]}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		d, err := ParseDelegation(in)
		if err != nil {
			return
		}
		out, err := EncodeDelegation(d)
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

// FuzzVerify feeds arbitrary headers (and statements) to the decoders and
// Verify: no panic, canonical round trips, and nothing but the sealed
// approval verifies.
func FuzzVerify(f *testing.F) {
	set, err := ParseKeySet(mustEncode(f, EncodeKeySet, keySetV2(f)))
	if err != nil {
		f.Fatal(err)
	}
	items := testItems("desired")
	root, proofs := tree(f, ClassCommand, items)
	st := statement(ClassCommand, issued)
	st.Root = root[:]
	stb := mustEncode(f, EncodeStatement, &st)
	h := headers(f, stb, mustSign(f, SignApproval, stb, keys(f, "alice", "bob", "dave")...), nil, proofs)[0]
	q := Query{DeviceID: items[0].device, FleetID: items[0].fleet, Class: ClassCommand, SubjectClass: items[0].subject,
		ContentHash: sha256.Sum256(items[0].content), Now: issued, ClockTrusted: true}
	f.Add(h)
	f.Add(stb)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, in []byte) {
		if s, err := ParseStatement(in); err == nil {
			if b, err := EncodeStatement(s); err != nil || !bytes.Equal(b, in) {
				t.Fatalf("statement round trip: %v", err)
			}
		}
		if hd, err := ParseHeader(in); err == nil {
			if b, err := EncodeHeader(hd); err != nil || !bytes.Equal(b, in) {
				t.Fatalf("header round trip: %v", err)
			}
		}
		if _, err := Verify(set, in, q); err == nil && !bytes.Equal(in, h) {
			// Another header may verify only for the same signed statement.
			hd, _ := ParseHeader(in)
			if !bytes.Equal(hd.Statement, stb) {
				t.Fatalf("forged approval verified: %x", in)
			}
		}
	})
}

// FuzzHeaderText: whatever decodes is canonical and within MaxHeaderSize.
func FuzzHeaderText(f *testing.F) {
	f.Add(EncodeHeaderText([]byte{0xa0, 1, 2}))
	f.Add("")
	f.Add("AQ==")
	f.Add("AB")
	f.Fuzz(func(t *testing.T, s string) {
		b, err := DecodeHeaderText(s)
		if err != nil {
			return
		}
		if EncodeHeaderText(b) != s || len(b) == 0 || len(b) > MaxHeaderSize {
			t.Fatalf("not canonical: %q", s)
		}
	})
}

func FuzzParsePrivateKey(f *testing.F) {
	f.Add(testKey(f, "alice").MarshalFile())
	f.Fuzz(func(t *testing.T, in []byte) {
		k, err := ParsePrivateKey(in)
		if err != nil {
			return
		}
		if !bytes.Equal(k.MarshalFile(), in) {
			t.Fatal("not canonical")
		}
		if b, _ := json.Marshal(k); string(b) != `"redacted"` {
			t.Fatalf("json %s", b)
		}
	})
}
