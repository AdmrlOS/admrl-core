package orgcontrol

import (
	"bytes"
	"errors"
	"testing"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// chainFixture signs versions 1, 2 and 3 of the test key set.
type chainFixture struct {
	sets []SignedKeySet // index i is version i+1
	ks   []*KeySet
}

func newChainFixture(t testing.TB) *chainFixture {
	t.Helper()
	v3 := keySetV2(t)
	v3.Version = 3
	f := &chainFixture{}
	for _, c := range []struct {
		s    *KeySet
		kids []string
	}{
		{keySetV1(t), []string{"alice", "bob"}},
		{keySetV2(t), []string{"alice", "bob", "dave"}},
		{v3, []string{"alice", "dave", "erin"}},
	} {
		doc := mustEncode(t, EncodeKeySet, c.s)
		f.sets = append(f.sets, SignedKeySet{Doc: doc, Signatures: mustSign(t, SignKeySet, doc, keys(t, c.kids...)...)})
		s, err := ParseKeySet(doc)
		if err != nil {
			t.Fatal(err)
		}
		f.ks = append(f.ks, s)
	}
	return f
}

// chain encodes versions from..to (1-based, inclusive).
func (f *chainFixture) chain(t testing.TB, from, to int) []byte {
	t.Helper()
	return mustEncode(t, EncodeChain, &Chain{Sets: f.sets[from-1 : to]})
}

func TestAdvance(t *testing.T) {
	f := newChainFixture(t)
	v1, v2 := f.ks[0], f.ks[1]

	// First pin takes the newest; earlier elements are not verified.
	got, err := Advance(nil, f.chain(t, 1, 3))
	if err != nil || got.Version != 3 {
		t.Fatalf("first pin: %v %+v", err, got)
	}
	badFirst := slicesClone(f.sets[:3])
	badFirst[0].Signatures = badFirst[1].Signatures // version 1 unsigned
	if got, err := Advance(nil, mustEncode(t, EncodeChain, &Chain{Sets: badFirst})); err != nil || got.Version != 3 {
		t.Fatalf("first pin with a bad older element: %v", err)
	}
	if got, err := Advance(nil, f.chain(t, 1, 1)); err != nil || got.Version != 1 {
		t.Fatalf("first pin of one: %v", err)
	}

	// Catch-up over two versions.
	if got, err := Advance(v1, f.chain(t, 1, 3)); err != nil || got.Version != 3 || !bytes.Equal(got.Bytes(), f.sets[2].Doc) {
		t.Fatalf("catch-up: %v", err)
	}
	if got, err := Advance(v1, f.chain(t, 2, 3)); err != nil || got.Version != 3 {
		t.Fatalf("catch-up without the pinned element: %v", err)
	}
	// Already current: the pinned set itself.
	if got, err := Advance(v2, f.chain(t, 1, 2)); err != nil || got != v2 {
		t.Fatalf("already current: %v", err)
	}
	if got, err := Advance(f.ks[2], f.chain(t, 1, 3)); err != nil || got != f.ks[2] {
		t.Fatalf("already current at the end: %v", err)
	}

	// Same version, other bytes.
	other := keySetV2(t)
	other.Enforce = ModeObserve
	otherDoc := mustEncode(t, EncodeKeySet, other)
	forked := []SignedKeySet{f.sets[0], {Doc: otherDoc, Signatures: mustSign(t, SignKeySet, otherDoc, keys(t, "alice", "bob", "dave")...)}, f.sets[2]}
	if _, err := Advance(v2, mustEncode(t, EncodeChain, &Chain{Sets: forked})); !errors.Is(err, ErrVersion) {
		t.Fatalf("same version other bytes: %v", err)
	}

	// Gap: version 3 after pinned version 1.
	if _, err := Advance(v1, f.chain(t, 3, 3)); !errors.Is(err, ErrVersion) {
		t.Fatalf("gap: %v", err)
	}

	// A bad signature in the middle: nothing advances.
	mid := slicesClone(f.sets[:3])
	mid[1].Signatures = mustSign(t, SignKeySet, mid[1].Doc, keys(t, "alice")...)
	if got, err := Advance(v1, mustEncode(t, EncodeChain, &Chain{Sets: mid})); !errors.Is(err, ErrPrevious) || got != nil {
		t.Fatalf("bad middle: %v %v", err, got)
	}
	// A bad last element: not even the good middle one is taken.
	last := slicesClone(f.sets[:3])
	last[2].Signatures = mid[1].Signatures
	if got, err := Advance(v1, mustEncode(t, EncodeChain, &Chain{Sets: last})); err == nil || got != nil {
		t.Fatalf("bad last: %v %v", err, got)
	}
	// First pin with a bad last element.
	if _, err := Advance(nil, mustEncode(t, EncodeChain, &Chain{Sets: last})); !errors.Is(err, ErrThreshold) {
		t.Fatalf("first pin, bad last: %v", err)
	}

	// Another org.
	foreign := keySetV1(t)
	foreign.Org = "org-other"
	fd := mustEncode(t, EncodeKeySet, foreign)
	fc := mustEncode(t, EncodeChain, &Chain{Sets: []SignedKeySet{{Doc: fd, Signatures: mustSign(t, SignKeySet, fd, keys(t, "alice", "bob")...)}}})
	if _, err := Advance(v2, fc); !errors.Is(err, ErrOrg) {
		t.Fatalf("other org: %v", err)
	}
}

func slicesClone(s []SignedKeySet) []SignedKeySet { return append([]SignedKeySet(nil), s...) }

func TestChainShape(t *testing.T) {
	f := newChainFixture(t)
	good := f.chain(t, 1, 3)
	if c, err := ParseChain(good); err != nil || len(c.Sets) != 3 {
		t.Fatal(err)
	}
	sig := []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "alice", Sig: []byte{1}}}
	foreign := keySetV2(t)
	foreign.Org = "org-other"
	fd := mustEncode(t, EncodeKeySet, foreign)
	many := make([]SignedKeySet, MaxChain+1)
	for i := range many {
		s := keySetV1(t)
		s.Version = uint64(i + 1)
		many[i] = SignedKeySet{Doc: mustEncode(t, EncodeKeySet, s), Signatures: sig}
	}
	for name, c := range map[string]struct {
		c    Chain
		want error
	}{
		"empty":            {Chain{}, ErrMalformed},
		"too many":         {Chain{Sets: many}, ErrMalformed},
		"no signatures":    {Chain{Sets: []SignedKeySet{{Doc: f.sets[0].Doc}}}, ErrMalformed},
		"over 2 x MaxSigs": {Chain{Sets: []SignedKeySet{{Doc: f.sets[0].Doc, Signatures: make([]sigverify.Sig, 2*MaxSigs+1)}}}, ErrMalformed},
		"bad document":     {Chain{Sets: []SignedKeySet{{Doc: []byte("{}"), Signatures: sig}}}, ErrMalformed},
		"descending":       {Chain{Sets: []SignedKeySet{f.sets[1], f.sets[0]}}, ErrVersion},
		"gap":              {Chain{Sets: []SignedKeySet{f.sets[0], f.sets[2]}}, ErrVersion},
		"repeated":         {Chain{Sets: []SignedKeySet{f.sets[0], f.sets[0]}}, ErrVersion},
		"two orgs":         {Chain{Sets: []SignedKeySet{f.sets[0], {Doc: fd, Signatures: sig}}}, ErrOrg},
	} {
		if _, err := EncodeChain(&c.c); !errors.Is(err, c.want) {
			t.Errorf("%s: encode %v", name, err)
		}
		raw, _ := encMode.Marshal(&c.c)
		if _, err := ParseChain(raw); !errors.Is(err, c.want) {
			t.Errorf("%s: parse %v", name, err)
		}
		if _, err := Advance(f.ks[0], raw); !errors.Is(err, c.want) {
			t.Errorf("%s: advance %v", name, err)
		}
	}
	if _, err := EncodeChain(&Chain{Sets: many[:MaxChain]}); err != nil {
		t.Fatalf("MaxChain sets: %v", err)
	}
	// 2 x MaxSigs on one element is fine (a rotation between disjoint sets).
	if _, err := EncodeChain(&Chain{Sets: []SignedKeySet{{Doc: f.sets[0].Doc, Signatures: make([]sigverify.Sig, 2*MaxSigs)}}}); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"empty":     nil,
		"oversized": make([]byte, MaxChainSize+1),
		"trailing":  append(bytes.Clone(good), 0),
		"not cbor":  []byte("{}"),
		"unknown":   append([]byte{0xa2}, append(good[1:], 0x02, 0x01)...),
	} {
		if _, err := ParseChain(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := Advance(nil, b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: advance %v", name, err)
		}
	}
	// Non-canonical: the array length in two bytes.
	nc := append([]byte{good[0], good[1], 0x98, byte(len(f.sets))}, good[3:]...)
	if _, err := ParseChain(nc); !errors.Is(err, ErrMalformed) {
		t.Fatalf("non-canonical: %v", err)
	}
	// Oversized on encode: one element with a huge signature.
	huge := Chain{Sets: []SignedKeySet{{Doc: f.sets[0].Doc, Signatures: []sigverify.Sig{{Sig: make([]byte, MaxChainSize)}}}}}
	if _, err := EncodeChain(&huge); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func FuzzAdvance(f *testing.F) {
	cf := newChainFixture(f)
	f.Add(cf.chain(f, 1, 3))
	f.Add(cf.chain(f, 2, 2))
	f.Add([]byte{0xa1, 0x01, 0x80})
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := ParseChain(in)
		if err == nil {
			out, err := EncodeChain(c)
			if err != nil || !bytes.Equal(out, in) {
				t.Fatalf("not canonical: %v", err)
			}
		}
		// Catch-up costs about 3 ms of signature checks per input, which
		// starves the fuzzer; TestAdvance covers it. Pinned at the newest
		// version and first pin (one element verified) run on every input.
		if got, err := Advance(cf.ks[2], in); err == nil && got != cf.ks[2] {
			t.Fatalf("moved past the newest signed version to %d", got.Version)
		}
		if got, err := Advance(nil, in); err == nil {
			signed := false
			for _, s := range cf.sets {
				signed = signed || bytes.Equal(got.Bytes(), s.Doc)
			}
			if !signed {
				t.Fatalf("first pin of an unsigned set")
			}
		}
	})
}
