package orgcontrol

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// fixture is key set version 2 pinned, the test delegation signed by its
// threshold, and a builder for approvals.
type fixture struct {
	set   *KeySet
	deleg *SignedDelegation
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	set, err := ParseKeySet(mustEncode(t, EncodeKeySet, keySetV2(t)))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{set: set, deleg: signedDeleg(t, testDelegation(t), "bob", "dave", "erin")}
}

func signedDeleg(t *testing.T, d *Delegation, kids ...string) *SignedDelegation {
	t.Helper()
	doc := mustEncode(t, EncodeDelegation, d)
	return &SignedDelegation{Doc: doc, Signatures: mustSign(t, SignDelegation, doc, keys(t, kids...)...)}
}

// statement is a valid statement of class issued at issued for its class's
// maximum lifetime or one hour, whichever is shorter.
func statement(class string, issued time.Time) Statement {
	life, _ := MaxLifetime(class)
	life = min(life, time.Hour)
	return Statement{Org: testOrg, SetVersion: 2, Class: class, Issued: issued.Unix(), Expires: issued.Add(life).Unix(), Nonce: testNonce(1)}
}

// approve builds the headers of items under st (root filled in), signed by
// kids, with d as the delegation (nil: threshold). It encodes st without
// checks, so tests can sign bad statements.
func approve(t *testing.T, st Statement, items []item, d *SignedDelegation, kids ...string) [][]byte {
	t.Helper()
	root, proofs := tree(t, st.Class, items)
	st.Root = root[:]
	stb, err := encMode.Marshal(&st)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := sign(ApprovalSignedBytes(stb), keys(t, kids...))
	if err != nil {
		t.Fatal(err)
	}
	return headers(t, stb, sigs, d, proofs)
}

var issued = t0.Add(48 * time.Hour)

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t)
	items := testItems("desired")
	now := issued.Add(time.Minute)
	for i, h := range approve(t, statement(ClassConfig, issued), items, f.deleg, "ci-1") {
		acc, err := Verify(f.set, h, items[i].query(ClassConfig, now))
		if err != nil || acc.Delegation != testDelegID || !slices.Equal(acc.Signers, []string{"ci-1"}) || !acc.TimeChecked ||
			!acc.Expires.Equal(issued.Add(time.Hour)) {
			t.Fatalf("item %d: %v %+v", i, err, acc)
		}
	}
	// Threshold: four signers sign, all four are reported.
	for i, h := range approve(t, statement(ClassCommand, issued), items, nil, "alice", "bob", "dave", "erin") {
		acc, err := Verify(f.set, h, items[i].query(ClassCommand, now))
		if err != nil || acc.Delegation != "" || len(acc.Signers) != 4 {
			t.Fatalf("item %d: %v %+v", i, err, acc)
		}
	}
	// One leaf: empty path.
	one := items[:1]
	h := approve(t, statement(ClassRelease, issued), one, nil, "alice", "bob", "dave")[0]
	if hd, _ := ParseHeader(h); len(hd.Path) != 0 || hd.TreeSize != 1 {
		t.Fatalf("one-leaf header %+v", hd)
	}
	if _, err := Verify(f.set, h, one[0].query(ClassRelease, now)); err != nil {
		t.Fatal(err)
	}
}

func reencode(t *testing.T, h []byte, edit func(*Header)) []byte {
	t.Helper()
	hd, err := ParseHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	edit(hd)
	b, err := encMode.Marshal(hd)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyRefuses(t *testing.T) {
	f := newFixture(t)
	items := testItems("desired")
	now := issued.Add(time.Minute)
	good := func(class string) []byte { return approve(t, statement(class, issued), items, f.deleg, "ci-1")[0] }
	thr := func(st Statement, kids ...string) []byte { return approve(t, st, items, nil, kids...)[0] }
	q := func(class string) Query { return items[0].query(class, now) }
	withDeleg := func(edit func(*Delegation), kids ...string) []byte {
		d := testDelegation(t)
		edit(d)
		if kids == nil {
			kids = []string{"bob", "dave", "erin"}
		}
		return approve(t, statement(ClassConfig, issued), items, signedDeleg(t, d, kids...), "ci-1")[0]
	}
	// A delegation document edited after signing.
	editedDoc := func(edit func([]byte) []byte) []byte {
		d := *f.deleg
		d.Doc = edit(bytes.Clone(d.Doc))
		d.Signatures = mustSignRaw(t, DelegationSignedBytes(d.Doc), "bob", "dave", "erin")
		return approve(t, statement(ClassConfig, issued), items, &d, "ci-1")[0]
	}
	st := func(edit func(*Statement)) Statement {
		s := statement(ClassCommand, issued)
		edit(&s)
		return s
	}
	revoked := *f.set
	revoked.RevokedDelegations = []string{"0000", testDelegID}
	zero := *f.set
	zero.Threshold = 0

	type tc struct {
		name  string
		set   *KeySet
		hdr   []byte
		q     Query
		want  error
		clock bool // also accepted with an untrusted clock
	}
	cfg := good(ClassConfig)
	cases := []tc{
		{name: "no key set", set: nil, hdr: cfg, q: q(ClassConfig), want: ErrNoKeySet},
		{name: "bad query device", hdr: cfg, q: func() Query { x := q(ClassConfig); x.DeviceID = "a\x00b"; return x }(), want: ErrQuery},
		{name: "bad query class", hdr: cfg, q: q("other"), want: ErrQuery},
		{name: "wrong org", hdr: thr(st(func(s *Statement) { s.Org = "org-other" }), "alice", "bob", "dave"), q: q(ClassCommand), want: ErrOrg},
		{name: "set version above the pinned set", hdr: thr(st(func(s *Statement) { s.SetVersion = 3 }), "alice", "bob", "dave"), q: q(ClassCommand), want: ErrSetVersion},
		{name: "class differs from query", hdr: cfg, q: q(ClassCommand), want: ErrClass},
		{name: "class not in delegation", hdr: approve(t, statement(ClassRelease, issued), items, f.deleg, "ci-1")[0], q: q(ClassRelease), want: ErrDelegClass},
		{name: "scope does not cover fleet", hdr: cfg, q: func() Query { x := q(ClassConfig); x.FleetID = "fleet-z"; return x }(), want: ErrScope},
		{name: "no fleet", hdr: cfg, q: func() Query { x := q(ClassConfig); x.FleetID = ""; return x }(), want: ErrScope},
		{name: "statement expired", hdr: cfg, q: func() Query { x := q(ClassConfig); x.Now = issued.Add(time.Hour); return x }(), want: ErrExpired, clock: true},
		{name: "statement not yet valid", hdr: cfg, q: func() Query { x := q(ClassConfig); x.Now = issued.Add(-Skew - time.Second); return x }(), want: ErrNotYet, clock: true},
		{name: "delegation expired",
			hdr: withDeleg(func(d *Delegation) { d.NotAfter = issued.Add(-time.Hour) }), q: q(ClassConfig), want: ErrDelegExpired, clock: true},
		{name: "delegation not yet valid",
			hdr: withDeleg(func(d *Delegation) { d.NotBefore = issued.Add(time.Hour); d.NotAfter = issued.Add(48 * time.Hour) }), q: q(ClassConfig), want: ErrDelegNotYet, clock: true},
		{name: "command over 1 hour", hdr: thr(st(func(s *Statement) { s.Expires = s.Issued + 3601 }), "alice", "bob", "dave"), q: q(ClassCommand), want: ErrLifetime},
		{name: "session over 1 hour", hdr: thr(func() Statement {
			s := statement(ClassSession, issued)
			s.Expires = s.Issued + 3601
			return s
		}(), "alice", "bob", "dave"), q: q(ClassSession), want: ErrLifetime},
		{name: "config over 30 days", hdr: thr(func() Statement {
			s := statement(ClassConfig, issued)
			s.Expires = s.Issued + 30*86400 + 1
			return s
		}(), "alice", "bob", "dave"), q: q(ClassConfig), want: ErrLifetime},
		{name: "release over 1 year", hdr: thr(func() Statement {
			s := statement(ClassRelease, issued)
			s.Expires = s.Issued + 365*86400 + 1
			return s
		}(), "alice", "bob", "dave"), q: q(ClassRelease), want: ErrLifetime},
		{name: "revoked delegation", set: &revoked, hdr: cfg, q: q(ClassConfig), want: ErrRevoked},
		{name: "delegation for a set version above the pinned set", hdr: withDeleg(func(d *Delegation) { d.SetVersion = 3 }), q: q(ClassConfig), want: ErrSetVersion},
		{name: "delegation for another org", hdr: withDeleg(func(d *Delegation) { d.Org = "org-other" }), q: q(ClassConfig), want: ErrOrg},
		{name: "delegation signed by fewer than m", hdr: withDeleg(func(*Delegation) {}, "bob", "dave"), q: q(ClassConfig), want: ErrDelegThreshold},
		{name: "delegation signed by a removed signer", hdr: withDeleg(func(*Delegation) {}, "bob", "dave", "carol"), q: q(ClassConfig), want: ErrDelegThreshold},
		{name: "delegate not the signer", hdr: approve(t, statement(ClassConfig, issued), items, f.deleg, "alice")[0], q: q(ClassConfig), want: ErrDelegate},
		{name: "delegate with only Ed25519 valid", hdr: corrupt(t, cfg, "ci-1", sigverify.AlgMLDSA87), q: q(ClassConfig), want: ErrDelegate},
		{name: "delegate with only ML-DSA valid", hdr: corrupt(t, cfg, "ci-1", sigverify.AlgEd25519), q: q(ClassConfig), want: ErrDelegate},
		{name: "hand-built set with threshold 0", set: &zero, hdr: thr(statement(ClassCommand, issued), "alice"), q: q(ClassCommand), want: ErrThreshold},
		{name: "threshold with m-1", hdr: thr(statement(ClassCommand, issued), "alice", "bob"), q: q(ClassCommand), want: ErrThreshold},
		{name: "threshold signer with one valid signature",
			hdr: corrupt(t, thr(statement(ClassCommand, issued), "alice", "bob", "dave"), "dave", sigverify.AlgMLDSA87), q: q(ClassCommand), want: ErrThreshold},
		{name: "duplicate signer counted once", hdr: reencode(t, thr(statement(ClassCommand, issued), "alice", "bob"), func(h *Header) {
			h.Signatures = append(h.Signatures, h.Signatures[:2]...)
		}), q: q(ClassCommand), want: ErrThreshold},
		{name: "proof for another device", hdr: cfg, q: items[1].query(ClassConfig, now), want: ErrProof},
		{name: "proof for other content", hdr: cfg, q: func() Query { x := q(ClassConfig); x.ContentHash[0] ^= 1; return x }(), want: ErrProof},
		{name: "proof for another subject class", hdr: cfg, q: func() Query { x := q(ClassConfig); x.SubjectClass = "other"; return x }(), want: ErrProof},
		{name: "proof with a wrong index", hdr: reencode(t, cfg, func(h *Header) { h.LeafIndex = 1 }), q: q(ClassConfig), want: ErrProof},
		{name: "proof with a wrong size", hdr: reencode(t, cfg, func(h *Header) { h.TreeSize = 5 }), q: q(ClassConfig), want: ErrProof},
		{name: "proof with a smaller size", hdr: reencode(t, cfg, func(h *Header) { h.TreeSize = 2 }), q: q(ClassConfig), want: ErrProof},
		{name: "proof path too short", hdr: reencode(t, cfg, func(h *Header) { h.Path = h.Path[:1] }), q: q(ClassConfig), want: ErrProof},
		{name: "trailing bytes", hdr: append(bytes.Clone(cfg), 0), q: q(ClassConfig), want: ErrMalformed},
		{name: "oversized header", hdr: make([]byte, MaxHeaderSize+1), q: q(ClassConfig), want: ErrMalformed},
		{name: "empty header", hdr: nil, q: q(ClassConfig), want: ErrMalformed},
		{name: "non-canonical header", hdr: nonCanonical(t, cfg), q: q(ClassConfig), want: ErrMalformed},
		{name: "non-canonical statement", hdr: nonCanonicalStatement(t, items), q: q(ClassCommand), want: ErrMalformed},
		{name: "unknown JSON member in delegation", hdr: editedDoc(func(b []byte) []byte {
			return append(b[:len(b)-1], []byte(`,"extra":1}`)...)
		}), q: q(ClassConfig), want: ErrMalformed},
		{name: "duplicate JSON member in delegation", hdr: editedDoc(func(b []byte) []byte {
			return append(b[:len(b)-1], []byte(`,"org":"org-test"}`)...)
		}), q: q(ClassConfig), want: ErrMalformed},
		{name: "whitespace in delegation", hdr: editedDoc(func(b []byte) []byte { return append(b, ' ') }), q: q(ClassConfig), want: ErrMalformed},
		{name: "unknown header key", hdr: withExtraKey(t, cfg), q: q(ClassConfig), want: ErrMalformed},
		{name: "empty path entry in header", hdr: withEmptyPath(t, thr(statement(ClassCommand, issued), "alice", "bob", "dave")), q: q(ClassCommand), want: ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set := f.set
			if c.set != nil || c.name == "no key set" {
				set = c.set
			}
			_, err := Verify(set, c.hdr, c.q)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if c.clock {
				c.q.ClockTrusted = false
				acc, err := Verify(set, c.hdr, c.q)
				if err != nil || acc.TimeChecked {
					t.Fatalf("untrusted clock: %v %+v", err, acc)
				}
			}
		})
	}
}

// F1 (C-D17): delegations and statements of an older set version verify
// against the pinned set's signers and threshold.
func TestOlderSetVersion(t *testing.T) {
	f := newFixture(t) // version 2 pinned
	items := testItems("desired")
	now := issued.Add(time.Minute)
	st1 := statement(ClassConfig, issued)
	st1.SetVersion = 1
	st2 := statement(ClassConfig, issued)
	cmd1 := statement(ClassCommand, issued)
	cmd1.SetVersion = 1
	kept := signedDeleg(t, v1Delegation(t, v1KeptID), "alice", "bob", "dave")       // all still in version 2: 3 of 3
	lost := signedDeleg(t, v1Delegation(t, v1LostID), "alice", "bob", "carol")      // carol removed: 2 of 3
	revoked := signedDeleg(t, v1Delegation(t, v1RevokedID), "alice", "bob", "dave") // revoked by version 2
	for _, c := range []struct {
		name  string
		st    Statement
		d     *SignedDelegation
		kids  []string
		want  error
		class string
	}{
		{"v1 delegation, v1 statement", st1, kept, []string{"ci-1"}, nil, ClassConfig},
		{"v1 delegation, v2 statement", st2, kept, []string{"ci-1"}, nil, ClassConfig},
		{"v2 delegation, v1 statement", st1, f.deleg, []string{"ci-1"}, nil, ClassConfig},
		{"v1 delegation, removed signer below the threshold", st1, lost, []string{"ci-1"}, ErrDelegThreshold, ClassConfig},
		{"v1 delegation revoked by v2", st1, revoked, []string{"ci-1"}, ErrRevoked, ClassConfig},
		{"v1 threshold statement, threshold of v2 met", cmd1, nil, []string{"alice", "bob", "dave"}, nil, ClassCommand},
		{"v1 threshold statement, removed signer below the threshold", cmd1, nil, []string{"alice", "bob", "carol"}, ErrThreshold, ClassCommand},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := approve(t, c.st, items, c.d, c.kids...)[0]
			acc, err := Verify(f.set, h, items[0].query(c.class, now))
			if !errors.Is(err, c.want) || (err == nil && !slices.Equal(acc.Signers, c.kids)) {
				t.Fatalf("got %v %+v, want %v", err, acc, c.want)
			}
		})
	}
	// VerifyDelegation directly.
	for name, c := range map[string]struct {
		d    *SignedDelegation
		want error
	}{"kept": {kept, nil}, "lost": {lost, ErrDelegThreshold}, "revoked": {revoked, ErrRevoked}} {
		if _, err := VerifyDelegation(f.set, c.d.Doc, c.d.Signatures); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

// F2: a rotation between disjoint sets needs both thresholds from different
// signers, up to 2 x MaxSigs signatures.
func TestRotationDisjoint(t *testing.T) {
	kids := func(p string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%s%02d", p, i))
		}
		return out
	}
	oldSet := keySetV1(t)
	oldSet.Signers, oldSet.Threshold = signers(t, kids("old", 20)...), 17
	newSet := keySetV2(t)
	newSet.Signers, newSet.Threshold = signers(t, kids("new", 20)...), 17
	cur, err := ParseKeySet(mustEncode(t, EncodeKeySet, oldSet))
	if err != nil {
		t.Fatal(err)
	}
	doc := mustEncode(t, EncodeKeySet, newSet)
	// Each side signs on its own (one call holds at most MaxSigners keys).
	sigs := append(mustSign(t, SignKeySet, doc, keys(t, kids("old", 17)...)...), mustSign(t, SignKeySet, doc, keys(t, kids("new", 17)...)...)...)
	if len(sigs) != 68 || len(sigs) <= MaxSigs {
		t.Fatalf("%d signatures", len(sigs))
	}
	if _, err := VerifyNext(cur, doc, sigs); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyNext(cur, doc, sigs[2:]); !errors.Is(err, ErrPrevious) {
		t.Fatal(err)
	}
	full := append(slices.Clone(sigs), make([]sigverify.Sig, 2*MaxSigs-len(sigs))...)
	if _, err := VerifyNext(cur, doc, full); err != nil {
		t.Fatalf("2 x MaxSigs: %v", err)
	}
	for _, bad := range [][]sigverify.Sig{nil, append(full, sigverify.Sig{})} {
		if _, err := VerifyNext(cur, doc, bad); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%d signatures: %v", len(bad), err)
		}
	}
	// Everywhere else the bound stays MaxSigs.
	if _, err := VerifyFirst(doc, sigs); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func mustSignRaw(t *testing.T, msg []byte, kids ...string) []sigverify.Sig {
	t.Helper()
	s, err := sign(msg, keys(t, kids...))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// corrupt flips a byte of kid's alg signature in h.
func corrupt(t *testing.T, h []byte, kid, alg string) []byte {
	return reencode(t, h, func(hd *Header) {
		for i, s := range hd.Signatures {
			if s.KeyID == kid && s.Alg == alg {
				hd.Signatures[i].Sig = bytes.Clone(s.Sig)
				hd.Signatures[i].Sig[0] ^= 1
			}
		}
	})
}

// nonCanonical encodes the same header with its map keys in reverse order.
func nonCanonical(t *testing.T, h []byte) []byte {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(h, &m); err != nil {
		t.Fatal(err)
	}
	b, err := cbor.EncOptions{Sort: cbor.SortNone}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	// Build the map by hand: header 0xa6, then keys 6..1.
	out := []byte{0xa0 + byte(len(m))}
	for k := 6; k >= 1; k-- {
		if v, ok := m[k]; ok {
			kb, _ := b.Marshal(k)
			out = append(append(out, kb...), v...)
		}
	}
	return out
}

func withExtraKey(t *testing.T, h []byte) []byte {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(h, &m); err != nil {
		t.Fatal(err)
	}
	m[9] = cbor.RawMessage{0x01}
	b, err := encMode.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withEmptyPath(t *testing.T, h []byte) []byte {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(h, &m); err != nil {
		t.Fatal(err)
	}
	m[6] = cbor.RawMessage{0x80} // empty array instead of an omitted path
	b, err := encMode.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nonCanonicalStatement signs a statement whose integer 2 is encoded in two
// bytes instead of one.
func nonCanonicalStatement(t *testing.T, items []item) []byte {
	s := statement(ClassCommand, issued)
	root, proofs := tree(t, s.Class, items)
	s.Root = root[:]
	stb, _ := encMode.Marshal(&s)
	i := bytes.Index(stb, []byte{0x02, 0x02}) // key 2, value 2
	if i < 0 {
		t.Fatal("set version not found")
	}
	bad := append(append(append([]byte{}, stb[:i+1]...), 0x18, 0x02), stb[i+2:]...)
	return headers(t, bad, mustSignRaw(t, ApprovalSignedBytes(bad), "alice", "bob", "dave"), nil, proofs[:1])[0]
}

func TestChain(t *testing.T) {
	v1doc := mustEncode(t, EncodeKeySet, keySetV1(t))
	v1, err := VerifyFirst(v1doc, mustSign(t, SignKeySet, v1doc, keys(t, "bob", "carol")...))
	if err != nil {
		t.Fatal(err)
	}
	v2doc := mustEncode(t, EncodeKeySet, keySetV2(t))
	v2, err := VerifyNext(v1, v2doc, mustSign(t, SignKeySet, v2doc, keys(t, "alice", "bob", "erin")...))
	if err != nil || v2.Version != 2 {
		t.Fatal(err)
	}
	v3 := keySetV2(t)
	v3.Version = 3
	v3doc := mustEncode(t, EncodeKeySet, v3)
	if _, err := VerifyNext(v2, v3doc, mustSign(t, SignKeySet, v3doc, keys(t, "alice", "bob", "erin")...)); err != nil {
		t.Fatal(err)
	}
	other := keySetV2(t)
	other.Org = "org-other"
	otherDoc := mustEncode(t, EncodeKeySet, other)
	// A version 2 that keeps only alice of version 1.
	rotated := keySetV2(t)
	rotated.Signers = signers(t, "alice", "erin", "frank", "gus")
	rotatedDoc := mustEncode(t, EncodeKeySet, rotated)

	for _, c := range []struct {
		name string
		cur  *KeySet
		doc  []byte
		kids []string
		want error
	}{
		{"replayed old version", v2, v1doc, []string{"alice", "bob", "carol"}, ErrVersion},
		{"same version again", v2, v2doc, []string{"alice", "bob", "dave", "erin"}, ErrVersion},
		{"skipped version", v1, v3doc, []string{"alice", "bob", "dave", "erin"}, ErrVersion},
		{"wrong org", v1, otherDoc, []string{"alice", "bob", "dave", "erin"}, ErrOrg},
		{"new set not signed by its own threshold", v1, v2doc, []string{"alice", "bob", "carol"}, ErrThreshold},
		{"old threshold not met", v1, rotatedDoc, []string{"alice", "erin", "frank"}, ErrPrevious},
		{"no current set", nil, v2doc, []string{"alice", "bob", "dave"}, ErrNoKeySet},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := VerifyNext(c.cur, c.doc, mustSignRaw(t, KeySetSignedBytes(c.doc), c.kids...)); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// First pin: own threshold, any version.
	if _, err := VerifyFirst(v1doc, mustSign(t, SignKeySet, v1doc, keys(t, "carol")...)); !errors.Is(err, ErrThreshold) {
		t.Fatal(err)
	}
	if _, err := VerifyFirst(v2doc, mustSign(t, SignKeySet, v2doc, keys(t, "alice", "bob", "dave")...)); err != nil {
		t.Fatal(err)
	}
	// Signatures over another domain do not count.
	if _, err := VerifyFirst(v1doc, mustSignRaw(t, DelegationSignedBytes(v1doc), "alice", "bob")); !errors.Is(err, ErrThreshold) {
		t.Fatal(err)
	}
	for _, sigs := range [][]sigverify.Sig{nil, make([]sigverify.Sig, MaxSigs+1)} {
		if _, err := VerifyFirst(v1doc, sigs); !errors.Is(err, ErrMalformed) {
			t.Fatal(err)
		}
		if _, err := VerifyDelegation(v2, []byte("{}"), sigs); !errors.Is(err, ErrMalformed) {
			t.Fatal(err)
		}
	}
	if _, err := VerifyFirst([]byte("{}"), mustSignRaw(t, []byte("x"), "alice")); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := VerifyNext(v1, []byte("{}"), mustSignRaw(t, []byte("x"), "alice")); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := VerifyDelegation(nil, nil, nil); !errors.Is(err, ErrNoKeySet) {
		t.Fatal(err)
	}
	if !strings.Contains(KeySetDomain, "\n") {
		t.Fatal("domain")
	}
}
