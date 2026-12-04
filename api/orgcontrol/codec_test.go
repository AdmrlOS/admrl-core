package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

func TestKeySetShape(t *testing.T) {
	doc := mustEncode(t, EncodeKeySet, keySetV1(t))
	s, err := ParseKeySet(doc)
	if err != nil || !bytes.Equal(s.Bytes(), doc) || s.Fingerprint() != sha256.Sum256(doc) {
		t.Fatalf("round trip: %v", err)
	}
	if !strings.HasPrefix(string(doc), `{"schema":"admiral.org-control/v1","org":"org-test","version":1,"threshold":2,"signers":[{"kid":"alice","keys":[{"alg":"Ed25519","key":"`) ||
		!strings.HasSuffix(string(doc), `"}]}],"enforce":"observe","not_before":"2026-12-05T00:00:00Z"}`) {
		t.Fatalf("layout %s", doc)
	}
	if !bytes.HasPrefix(KeySetSignedBytes(doc), []byte("admiral-org-control/v1\n{")) {
		t.Fatal("signed bytes")
	}
	edits := map[string]func(*KeySet){
		"schema":         func(s *KeySet) { s.Schema = "admiral.org-control/v2" },
		"org":            func(s *KeySet) { s.Org = "org test" },
		"version 0":      func(s *KeySet) { s.Version = 0 },
		"threshold 0":    func(s *KeySet) { s.Threshold = 0 },
		"threshold over": func(s *KeySet) { s.Threshold = 5 },
		"no signers":     func(s *KeySet) { s.Signers = nil; s.Threshold = 1 },
		"enforce":        func(s *KeySet) { s.Enforce = "on" },
		"fraction":       func(s *KeySet) { s.NotBefore = t0.Add(time.Millisecond) },
		"not utc":        func(s *KeySet) { s.NotBefore = t0.In(time.FixedZone("x", 3600)) },
		"zero time":      func(s *KeySet) { s.NotBefore = time.Time{} },
		"duplicate kid":  func(s *KeySet) { s.Signers[1].KID = "alice" },
		"key reused":     func(s *KeySet) { s.Signers[1].Keys = s.Signers[0].Keys },
		"one key reused": func(s *KeySet) { s.Signers[1].Keys = []sigverify.Key{s.Signers[1].Keys[0], s.Signers[0].Keys[1]} },
		"keys swapped": func(s *KeySet) {
			s.Signers[0].Keys[0], s.Signers[0].Keys[1] = s.Signers[0].Keys[1], s.Signers[0].Keys[0]
		},
		"one key":             func(s *KeySet) { s.Signers[0].Keys = s.Signers[0].Keys[:1] },
		"short key":           func(s *KeySet) { s.Signers[0].Keys[0].Key = s.Signers[0].Keys[0].Key[:31] },
		"ml-dsa-65":           func(s *KeySet) { s.Signers[0].Keys[1].Alg = sigverify.AlgMLDSA65 },
		"bad kid":             func(s *KeySet) { s.Signers[0].KID = "al ice" },
		"revoked unsorted":    func(s *KeySet) { s.RevokedDelegations = []string{testDelegID, "00000000000000000000000000000000"} },
		"revoked duplicate":   func(s *KeySet) { s.RevokedDelegations = []string{testDelegID, testDelegID} },
		"revoked bad id":      func(s *KeySet) { s.RevokedDelegations = []string{"ABCDEF00112233445566778899AABBCC"} },
		"too many signers":    func(s *KeySet) { s.Signers = signers(t, kidsN(33)...) },
		"too many revocation": func(s *KeySet) { s.RevokedDelegations = idsN(MaxRevoked + 1) },
	}
	for name, edit := range edits {
		s := keySetV1(t)
		edit(s)
		if _, err := EncodeKeySet(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: encode %v", name, err)
		}
		// The same document, bypassing the encoder's checks, does not parse.
		if b, err := json.Marshal(s); err == nil {
			if _, err := ParseKeySet(b); !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: parse %v", name, err)
			}
		}
	}
	for name, b := range map[string][]byte{
		"empty":           nil,
		"too large":       make([]byte, MaxKeySetSize+1),
		"whitespace":      append([]byte(" "), doc...),
		"trailing":        append(bytes.Clone(doc), '\n'),
		"unknown member":  append(bytes.Clone(doc[:len(doc)-1]), []byte(`,"x":1}`)...),
		"duplicate":       append(bytes.Clone(doc[:len(doc)-1]), []byte(`,"version":1}`)...),
		"empty revoked":   append(bytes.Clone(doc[:len(doc)-1]), []byte(`,"revoked_delegations":[]}`)...),
		"other case":      bytes.Replace(doc, []byte(`"org"`), []byte(`"ORG"`), 1),
		"escaped":         bytes.Replace(doc, []byte(`"org-test"`), []byte(`"org\u002dtest"`), 1),
		"padded base64":   bytes.Replace(doc, []byte(`2hI"`), []byte(`2hI="`), 1),
		"offset time":     bytes.Replace(doc, []byte(`00:00:00Z`), []byte(`00:00:00+00:00`), 1),
		"version float":   bytes.Replace(doc, []byte(`"version":1`), []byte(`"version":1.0`), 1),
		"version leading": bytes.Replace(doc, []byte(`"version":1`), []byte(`"version":01`), 1),
		"not json":        []byte("version: 1"),
	} {
		if _, err := ParseKeySet(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Revocation lookup.
	s.RevokedDelegations = []string{"00000000000000000000000000000000", testDelegID}
	if !s.Revoked(testDelegID) || s.Revoked("11111111111111111111111111111111") {
		t.Fatal("Revoked")
	}
}

func kidsN(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("k%02d", i))
	}
	return out
}

func idsN(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%032x", i))
	}
	return out
}

// The largest legal key set and delegation fit their size caps.
func TestLargestFit(t *testing.T) {
	long := func(prefix string) string { return prefix + strings.Repeat("x", MaxID-len(prefix)) }
	s := keySetV1(t)
	s.Org = long("org")
	s.Signers = nil
	for i := range MaxSigners {
		sg := testKey(t, fmt.Sprintf("k%02d", i)).Signer()
		sg.KID = long(sg.KID)
		s.Signers = append(s.Signers, sg)
	}
	s.Threshold = MaxSigners
	s.RevokedDelegations = idsN(MaxRevoked)
	b, err := EncodeKeySet(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKeySet(b); err != nil {
		t.Fatal(err)
	}
	t.Logf("largest key set %d bytes of %d", len(b), MaxKeySetSize)

	d := testDelegation(t)
	d.Org = long("org")
	d.Delegate.KID = long("ci")
	d.Classes = Classes()
	d.Scope = nil
	for i := range MaxScope {
		d.Scope = append(d.Scope, long(fmt.Sprintf("f%03d", i)))
	}
	db, err := EncodeDelegation(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("largest delegation %d bytes of %d", len(db), MaxDelegationSize)

	// The largest legal header: a delegation signed by 32 signers, a delegate
	// pair and a full path.
	var sigs []sigverify.Sig
	for range MaxSigners {
		sigs = append(sigs, sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: long("k"), Sig: make([]byte, 64)},
			sigverify.Sig{Alg: sigverify.AlgMLDSA87, KeyID: long("k"), Sig: make([]byte, 4627)})
	}
	st := statement(ClassCommand, issued)
	st.Org = long("org")
	st.Root = make([]byte, 32)
	stb := mustEncode(t, EncodeStatement, &st)
	path := make([][]byte, MaxPath)
	for i := range path {
		path[i] = make([]byte, 32)
	}
	h, err := EncodeHeader(&Header{Statement: stb, Signatures: sigs[:2], Delegation: &SignedDelegation{Doc: db, Signatures: sigs},
		LeafIndex: 1<<63 - 1, TreeSize: 1<<63 + 1, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHeader(h); err != nil {
		t.Fatal(err)
	}
	t.Logf("largest header %d bytes of %d", len(h), MaxHeaderSize)
}

func TestDelegationShape(t *testing.T) {
	doc := mustEncode(t, EncodeDelegation, testDelegation(t))
	if !strings.HasPrefix(string(doc), `{"schema":"admiral.org-delegation/v1","id":"00112233445566778899aabbccddeeff","org":"org-test","set_version":2,"delegate":{"kid":"ci-1","keys":[`) ||
		!strings.HasSuffix(string(doc), `"classes":["command","config"],"scope":["fleet-a","fleet-b"],"not_before":"2026-12-06T00:00:00Z","not_after":"2027-01-05T00:00:00Z"}`) {
		t.Fatalf("layout %s", doc)
	}
	if d, err := ParseDelegation(doc); err != nil || d.ID != testDelegID {
		t.Fatal(err)
	}
	all := testDelegation(t)
	all.Scope = []string{ScopeAll}
	if _, err := EncodeDelegation(all); err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(*Delegation){
		"schema":           func(d *Delegation) { d.Schema = "x" },
		"id upper":         func(d *Delegation) { d.ID = strings.ToUpper(testDelegID) },
		"id short":         func(d *Delegation) { d.ID = testDelegID[:30] },
		"org":              func(d *Delegation) { d.Org = "" },
		"set version 0":    func(d *Delegation) { d.SetVersion = 0 },
		"no classes":       func(d *Delegation) { d.Classes = nil },
		"unknown class":    func(d *Delegation) { d.Classes = []string{"admin"} },
		"classes unsorted": func(d *Delegation) { d.Classes = []string{ClassConfig, ClassCommand} },
		"classes repeated": func(d *Delegation) { d.Classes = []string{ClassConfig, ClassConfig} },
		"no scope":         func(d *Delegation) { d.Scope = nil },
		"star and fleet":   func(d *Delegation) { d.Scope = []string{ScopeAll, "fleet-a"} },
		"scope unsorted":   func(d *Delegation) { d.Scope = []string{"fleet-b", "fleet-a"} },
		"scope too long":   func(d *Delegation) { d.Scope = kidsN(MaxScope + 1) },
		"over 90 days":     func(d *Delegation) { d.NotAfter = d.NotBefore.Add(MaxDelegationLifetime + time.Second) },
		"backwards":        func(d *Delegation) { d.NotAfter = d.NotBefore },
		"fraction":         func(d *Delegation) { d.NotAfter = d.NotAfter.Add(time.Millisecond) },
		"delegate keys":    func(d *Delegation) { d.Delegate.Keys = nil },
	}
	for name, edit := range edits {
		d := testDelegation(t)
		edit(d)
		if _, err := EncodeDelegation(d); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: encode %v", name, err)
		}
		if b, err := json.Marshal(d); err == nil {
			if _, err := ParseDelegation(b); !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: parse %v", name, err)
			}
		}
	}
	ninety := testDelegation(t)
	ninety.NotAfter = ninety.NotBefore.Add(MaxDelegationLifetime)
	if _, err := EncodeDelegation(ninety); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDelegation(make([]byte, MaxDelegationSize+1)); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestStatementShape(t *testing.T) {
	good := statement(ClassCommand, issued)
	good.Root = make([]byte, 32)
	b := mustEncode(t, EncodeStatement, &good)
	if s, err := ParseStatement(b); err != nil || s.Class != ClassCommand {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Statement){
		"org":          func(s *Statement) { s.Org = "" },
		"set version":  func(s *Statement) { s.SetVersion = 0 },
		"class":        func(s *Statement) { s.Class = "admin" },
		"root":         func(s *Statement) { s.Root = s.Root[:31] },
		"issued 0":     func(s *Statement) { s.Issued = 0 },
		"expires":      func(s *Statement) { s.Expires = s.Issued },
		"far future":   func(s *Statement) { s.Expires = maxUnix + 1 },
		"nonce":        func(s *Statement) { s.Nonce = s.Nonce[:15] },
		"over the cap": func(s *Statement) { s.Expires = s.Issued + 3601 },
	} {
		s := good
		edit(&s)
		_, err := EncodeStatement(&s)
		want := ErrMalformed
		if name == "over the cap" {
			want = ErrLifetime
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: encode %v", name, err)
		}
		raw, _ := encMode.Marshal(&s)
		if _, err := ParseStatement(raw); !errors.Is(err, want) {
			t.Errorf("%s: parse %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{"empty": nil, "big": make([]byte, MaxStatementSize+1), "trailing": append(bytes.Clone(b), 0)} {
		if _, err := ParseStatement(raw); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range Classes() {
		if l, ok := MaxLifetime(c); !ok || l <= 0 {
			t.Errorf("class %s has no lifetime", c)
		}
	}
	if _, ok := MaxLifetime("admin"); ok {
		t.Fatal("unknown class has a lifetime")
	}
}

func TestHeaderShape(t *testing.T) {
	st := statement(ClassCommand, issued)
	st.Root = make([]byte, 32)
	stb := mustEncode(t, EncodeStatement, &st)
	sig := []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "a", Sig: []byte{1}}}
	for name, h := range map[string]Header{
		"no statement":  {Signatures: sig, TreeSize: 1},
		"no signatures": {Statement: stb, TreeSize: 1},
		"size 0":        {Statement: stb, Signatures: sig},
		"index outside": {Statement: stb, Signatures: sig, LeafIndex: 1, TreeSize: 1},
		"long path":     {Statement: stb, Signatures: sig, TreeSize: 2, Path: make([][]byte, MaxPath+1)},
		"short hash":    {Statement: stb, Signatures: sig, TreeSize: 2, Path: [][]byte{{1}}},
		"empty deleg":   {Statement: stb, Signatures: sig, TreeSize: 1, Delegation: &SignedDelegation{Signatures: sig}},
		"deleg no sigs": {Statement: stb, Signatures: sig, TreeSize: 1, Delegation: &SignedDelegation{Doc: []byte("{}")}},
		"too many sigs": {Statement: stb, Signatures: make([]sigverify.Sig, MaxSigs+1), TreeSize: 1},
		"big statement": {Statement: make([]byte, MaxStatementSize+1), Signatures: sig, TreeSize: 1},
	} {
		if _, err := EncodeHeader(&h); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: encode %v", name, err)
		}
		raw, _ := encMode.Marshal(&h)
		if _, err := ParseHeader(raw); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: parse %v", name, err)
		}
	}
	// Signature lists over MaxSigs are refused by the decoder's array bound.
	big := Header{Statement: stb, Signatures: make([]sigverify.Sig, MaxSigs+1), TreeSize: 1}
	if raw, _ := encMode.Marshal(&big); raw != nil {
		if _, err := ParseHeader(raw); !errors.Is(err, ErrMalformed) {
			t.Fatal(err)
		}
	}
	// Oversized on encode.
	huge := Header{Statement: stb, Signatures: []sigverify.Sig{{Sig: make([]byte, MaxHeaderSize)}}, TreeSize: 1}
	if _, err := EncodeHeader(&huge); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestLeaf(t *testing.T) {
	var h [32]byte
	for name, f := range map[string][3]string{
		"class":   {"admin", "d", "s"},
		"device":  {ClassConfig, "", "s"},
		"nul":     {ClassConfig, "a\x00b", "s"},
		"space":   {ClassConfig, "d", "a b"},
		"long":    {ClassConfig, strings.Repeat("d", MaxDeviceID+1), "s"},
		"subject": {ClassConfig, "d", strings.Repeat("s", MaxSubjectClass+1)},
	} {
		if _, err := Leaf(f[0], f[1], f[2], h); !errors.Is(err, ErrQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Moving a byte between fields changes the leaf.
	a, _ := Leaf(ClassConfig, "ab", "c", h)
	b, _ := Leaf(ClassConfig, "a", "bc", h)
	if a == b {
		t.Fatal("ambiguous leaf")
	}
}

// The root binds the leaf, not the claimed size: an index and size the
// verifier reads the same path with (index 0 of 3 or of 4) still prove the
// leaf is in the tree the statement signed.
func TestProofSizeNotBound(t *testing.T) {
	f := newFixture(t)
	items := testItems("desired")
	h := approve(t, statement(ClassConfig, issued), items, f.deleg, "ci-1")[0]
	h4 := reencode(t, h, func(h *Header) { h.TreeSize = 4 })
	if _, err := Verify(f.set, h4, items[0].query(ClassConfig, issued)); err != nil {
		t.Fatal(err)
	}
}
