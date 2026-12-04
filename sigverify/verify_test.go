package sigverify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// signers makes Ed25519 and ML-DSA-87 keys per kid at test time. Every kid
// shares the frozen SLH-DSA vector key (this package has no SLH-DSA signer),
// so every test signs that vector's message.
type signers struct {
	tb             testing.TB
	msg            []byte
	slhPub, slhSig []byte
	ed             map[string]ed25519.PrivateKey
	ml             map[string]*mldsa.PrivateKey
}

func newSigners(tb testing.TB) *signers {
	pub, msg, sig := loadVector(tb, AlgSLHDSASHA2192)
	return &signers{tb: tb, msg: msg, slhPub: pub, slhSig: sig, ed: map[string]ed25519.PrivateKey{}, ml: map[string]*mldsa.PrivateKey{}}
}

func (s *signers) keys(kid string) (ed25519.PrivateKey, *mldsa.PrivateKey) {
	if s.ed[kid] == nil {
		_, e, err := ed25519.GenerateKey(nil)
		if err != nil {
			s.tb.Fatal(err)
		}
		m, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			s.tb.Fatal(err)
		}
		s.ed[kid], s.ml[kid] = e, m
	}
	return s.ed[kid], s.ml[kid]
}

// entry is a trust entry with Ed25519 and optionally ML-DSA-87 and SLH-DSA.
func (s *signers) entry(kid, role string, ml, slh bool) Entry {
	e, m := s.keys(kid)
	en := Entry{KeyID: kid, Role: role, Pub: Base64URL(e.Public().(ed25519.PublicKey))}
	if ml {
		en.Keys = append(en.Keys, Key{Alg: AlgMLDSA87, Key: m.PublicKey().Bytes()})
	}
	if slh {
		en.Keys = append(en.Keys, Key{Alg: AlgSLHDSASHA2192, Key: s.slhPub})
	}
	return en
}

func (s *signers) sign(kid string, ed, ml, slh bool) []Sig {
	e, m := s.keys(kid)
	var sigs []Sig
	if ed {
		sigs = append(sigs, Sig{Alg: AlgEd25519, KeyID: kid, Sig: ed25519.Sign(e, s.msg)})
	}
	if ml {
		b, err := m.Sign(nil, s.msg, nil)
		if err != nil {
			s.tb.Fatal(err)
		}
		sigs = append(sigs, Sig{Alg: AlgMLDSA87, KeyID: kid, Sig: b})
	}
	if slh {
		sigs = append(sigs, Sig{Alg: AlgSLHDSASHA2192, KeyID: kid, Sig: s.slhSig})
	}
	return sigs
}

func revoking(algs, kids []string) *Policy {
	p := DefaultPolicy()
	p.Sequence = 1
	p.Revoked = Revoked{Algs: algs, Kids: kids}
	return p
}

func cat(lists ...[]Sig) []Sig {
	var out []Sig
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func TestVerifyMatrix(t *testing.T) {
	s := newSigners(t)
	legacy := Entry{KeyID: "old", Pub: s.entry("old", "", false, false).Pub}
	full := s.entry("b", RoleBuild, true, true)
	b2 := s.entry("b2", "", true, true)
	wit := s.entry("w", RoleWitness, true, true)
	pqOnly := s.entry("m", RoleBuild, true, false) // Ed25519 + ML-DSA-87, no hash key
	triple := s.sign("b", true, true, true)
	witTriple := s.sign("w", true, true, true)
	flipped := s.sign("b", true, true, true)
	flipped[1].Sig = append([]byte(nil), flipped[1].Sig...)
	flipped[1].Sig[7] ^= 1
	bad := func(alg, kid string, n int) Sig { return Sig{Alg: alg, KeyID: kid, Sig: make([]byte, n)} }

	cases := []struct {
		name    string
		trust   []Entry
		pol     *Policy
		purpose Purpose
		sigs    []Sig
		want    error
		signers []Signer
	}{
		{"legacy entry, Ed25519 alone, release", []Entry{legacy}, nil, PurposeRelease, s.sign("old", true, false, false), nil, []Signer{{"old", RoleBuild}}},
		{"legacy entry, Ed25519 alone, grant", []Entry{legacy}, nil, PurposeGrant, s.sign("old", true, false, false), nil, []Signer{{"old", RoleBuild}}},
		{"legacy entry, no signature", []Entry{legacy}, nil, PurposeRelease, nil, ErrNotVerified, nil},
		{"legacy entry, Ed25519 revoked", []Entry{legacy}, revoking([]string{AlgEd25519}, nil), PurposeRelease, s.sign("old", true, false, false), ErrNotVerified, nil},
		{"full triple", []Entry{full}, nil, PurposeRelease, triple, nil, []Signer{{"b", RoleBuild}}},
		{"triple, missing Ed25519", []Entry{full}, nil, PurposeRelease, s.sign("b", false, true, true), ErrNotVerified, nil},
		{"triple, missing ML-DSA-87", []Entry{full}, nil, PurposeRelease, s.sign("b", true, false, true), ErrNotVerified, nil},
		{"triple, missing SLH-DSA", []Entry{full}, nil, PurposeRelease, s.sign("b", true, true, false), ErrNotVerified, nil},
		{"ratchet beyond policy: grant still needs the SLH-DSA key's signature", []Entry{full}, nil, PurposeGrant, s.sign("b", true, true, false), ErrNotVerified, nil},
		{"triple, one signature altered", []Entry{full}, nil, PurposeRelease, flipped, ErrNotVerified, nil},
		{"entry without a hash key, release", []Entry{pqOnly}, nil, PurposeRelease, s.sign("m", true, true, false), ErrNotVerified, nil},
		{"entry without a hash key, grant", []Entry{pqOnly}, nil, PurposeGrant, s.sign("m", true, true, false), nil, []Signer{{"m", RoleBuild}}},
		{"two build sets, witness trusted", []Entry{full, b2, wit}, nil, PurposeRelease, cat(triple, s.sign("b2", true, true, true)), ErrNotVerified, []Signer{{"b", RoleBuild}, {"b2", RoleBuild}}},
		{"witness set alone, release", []Entry{full, wit}, nil, PurposeRelease, witTriple, ErrNotVerified, []Signer{{"w", RoleWitness}}},
		{"build plus witness", []Entry{full, wit}, nil, PurposeRelease, cat(triple, witTriple), nil, []Signer{{"b", RoleBuild}, {"w", RoleWitness}}},
		{"witness trusted, online purpose needs one set", []Entry{full, wit}, nil, PurposeGrant, triple, nil, []Signer{{"b", RoleBuild}}},
		{"revoked build kid", []Entry{full, wit}, revoking(nil, []string{"b"}), PurposeRelease, cat(triple, witTriple), ErrNotVerified, []Signer{{"w", RoleWitness}}},
		{"revoked witness kid: build alone", []Entry{full, wit}, revoking(nil, []string{"w"}), PurposeRelease, triple, nil, []Signer{{"b", RoleBuild}}},
		{"revoked SLH-DSA: two families pass", []Entry{full}, revoking([]string{AlgSLHDSASHA2192}, nil), PurposeRelease, s.sign("b", true, true, false), nil, []Signer{{"b", RoleBuild}}},
		{"revoked ML-DSA-87: ec and hash pass", []Entry{full}, revoking([]string{AlgMLDSA87}, nil), PurposeRelease, s.sign("b", true, false, true), nil, []Signer{{"b", RoleBuild}}},
		{"revoked SLH-DSA and Ed25519: below floor", []Entry{full}, revoking([]string{AlgSLHDSASHA2192, AlgEd25519}, nil), PurposeRelease, triple, ErrBelowFloor, nil},
		{"revoked Ed25519, online keeps one family", []Entry{full}, revoking([]string{AlgEd25519}, nil), PurposeGrant, s.sign("b", false, true, true), nil, []Signer{{"b", RoleBuild}}},
		{"revoked Ed25519 and ML-DSA-87: online below floor", []Entry{full}, revoking([]string{AlgEd25519, AlgMLDSA87}, nil), PurposeGrant, triple, ErrBelowFloor, nil},
		{"unknown alg, wrong size and unknown kid ignored", []Entry{full}, nil, PurposeRelease,
			cat([]Sig{bad("FOO-1", "b", 64), bad(AlgEd25519, "b", 63), bad(AlgMLDSA87, "nobody", 4627)}, triple), nil, []Signer{{"b", RoleBuild}}},
		{"ignored signatures cannot complete a set", []Entry{full}, nil, PurposeRelease,
			cat([]Sig{bad("FOO-1", "b", 64)}, s.sign("b", true, true, false)), ErrNotVerified, nil},
		{"invalid duplicate beside a valid one", []Entry{full}, nil, PurposeRelease, cat([]Sig{bad(AlgEd25519, "b", 64)}, triple), nil, []Signer{{"b", RoleBuild}}},
		{"too many signatures", []Entry{full}, nil, PurposeRelease, make([]Sig, MaxSigs+1), ErrTooManySigs, nil},
		{"unknown purpose", []Entry{full}, nil, Purpose("loader"), triple, ErrPurpose, nil},
		{"duplicate kid in trust", []Entry{full, full}, nil, PurposeRelease, triple, ErrTrust, nil},
		{"empty trust", nil, nil, PurposeRelease, triple, ErrNotVerified, nil},
	}
	for _, c := range cases {
		res, err := Verify(c.trust, c.pol, c.purpose, s.msg, c.sigs)
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
		if !reflect.DeepEqual(res.Signers, c.signers) {
			t.Errorf("%s: signers %v, want %v", c.name, res.Signers, c.signers)
		}
	}
}

func TestVerifyPolicyFamilies(t *testing.T) {
	s := newSigners(t)
	full := s.entry("b", RoleBuild, true, true)
	pqOnly := s.entry("m", RoleBuild, true, false)
	// The compiled floor always applies: a policy that drops the hash family
	// for releases still needs it.
	loose := DefaultPolicy()
	loose.Require[PurposeRelease] = []string{FamilyEC}
	if _, err := Verify([]Entry{pqOnly}, loose, PurposeRelease, s.msg, s.sign("m", true, true, false)); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("policy below the compiled floor: %v", err)
	}
	// A stricter policy adds a family for an online purpose.
	strict := DefaultPolicy()
	strict.Require[PurposeGrant] = []string{FamilyEC, FamilyLattice, FamilyHash}
	if _, err := Verify([]Entry{pqOnly}, strict, PurposeGrant, s.msg, s.sign("m", true, true, false)); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("added family not enforced: %v", err)
	}
	if _, err := Verify([]Entry{full}, strict, PurposeGrant, s.msg, s.sign("b", true, true, true)); err != nil {
		t.Fatal(err)
	}
	// A family this verifier has no algorithm for can never be satisfied.
	strict.Require[PurposeGrant] = append(strict.Require[PurposeGrant], "code")
	if _, err := Verify([]Entry{full}, strict, PurposeGrant, s.msg, s.sign("b", true, true, true)); !errors.Is(err, ErrUnknownFamily) {
		t.Fatalf("unknown family: %v", err)
	}
}

func TestSatisfiable(t *testing.T) {
	s := newSigners(t)
	legacy := Entry{KeyID: "old", Pub: s.entry("old", "", false, false).Pub}
	full := s.entry("b", RoleBuild, true, true)
	wit := s.entry("w", RoleWitness, true, true)
	pqWit := s.entry("pw", RoleWitness, true, false) // no hash key: cannot complete root class
	pqOnly := s.entry("m", RoleBuild, true, false)
	loose := DefaultPolicy()
	loose.Require[PurposeRelease] = []string{FamilyEC}

	cases := []struct {
		name    string
		trust   []Entry
		pol     *Policy
		purpose Purpose
		want    error
	}{
		{"legacy entry", []Entry{legacy}, nil, PurposeRelease, nil},
		{"legacy entry, Ed25519 revoked", []Entry{legacy}, revoking([]string{AlgEd25519}, nil), PurposeRelease, ErrUnsatisfiable},
		{"legacy entry, Ed25519 revoked, policy purpose", []Entry{legacy}, revoking([]string{AlgEd25519}, nil), PurposePolicy, ErrUnsatisfiable},
		{"triple", []Entry{full}, nil, PurposeRelease, nil},
		{"triple, SLH-DSA revoked", []Entry{full}, revoking([]string{AlgSLHDSASHA2192}, nil), PurposeRelease, nil},
		{"triple, ML-DSA-87 revoked", []Entry{full}, revoking([]string{AlgMLDSA87}, nil), PurposePolicy, nil},
		{"triple, Ed25519 revoked", []Entry{full}, revoking([]string{AlgEd25519}, nil), PurposeRelease, nil},
		{"triple and legacy, Ed25519 revoked", []Entry{legacy, full}, revoking([]string{AlgEd25519}, nil), PurposeRelease, nil},
		{"entry without a hash key, release", []Entry{pqOnly}, nil, PurposeRelease, ErrUnsatisfiable},
		{"entry without a hash key, compiled floor beats a loose policy", []Entry{pqOnly}, loose, PurposeRelease, ErrUnsatisfiable},
		{"entry without a hash key, SLH-DSA revoked", []Entry{pqOnly}, revoking([]string{AlgSLHDSASHA2192}, nil), PurposeRelease, nil},
		{"entry without a hash key, grant", []Entry{pqOnly}, nil, PurposeGrant, nil},
		{"build and witness", []Entry{full, wit}, nil, PurposeRelease, nil},
		{"witness present, only the build entry can complete", []Entry{full, pqWit}, nil, PurposeRelease, ErrUnsatisfiable},
		{"witness present, only the build entry can complete, policy", []Entry{full, pqWit}, nil, PurposePolicy, ErrUnsatisfiable},
		{"witness present, online purpose needs one set", []Entry{full, pqWit}, nil, PurposeGrant, nil},
		{"witness alone", []Entry{wit}, nil, PurposeRelease, ErrUnsatisfiable},
		{"witness kid revoked: build alone", []Entry{full, pqWit}, revoking(nil, []string{"pw"}), PurposeRelease, nil},
		{"build kid revoked", []Entry{full, wit}, revoking(nil, []string{"b"}), PurposeRelease, ErrUnsatisfiable},
		{"below the floor", []Entry{full}, revoking([]string{AlgSLHDSASHA2192, AlgEd25519}, nil), PurposeRelease, ErrBelowFloor},
		{"online below the floor", []Entry{full}, revoking([]string{AlgEd25519, AlgMLDSA87}, nil), PurposeGrant, ErrBelowFloor},
		{"empty trust", nil, nil, PurposeRelease, ErrUnsatisfiable},
		{"unknown purpose", []Entry{full}, nil, Purpose("loader"), ErrPurpose},
		{"duplicate kid", []Entry{full, full}, nil, PurposeRelease, ErrTrust},
	}
	for _, c := range cases {
		err := Satisfiable(c.trust, c.pol, c.purpose)
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}
	// An unknown family is never satisfiable.
	strict := DefaultPolicy()
	strict.Require[PurposeRelease] = append(strict.Require[PurposeRelease], "code")
	if err := Satisfiable([]Entry{full}, strict, PurposeRelease); !errors.Is(err, ErrUnknownFamily) {
		t.Fatalf("unknown family: %v", err)
	}
}

func TestInventory(t *testing.T) {
	s := newSigners(t)
	legacy := Entry{KeyID: "old", Pub: s.entry("old", "", false, false).Pub}
	wit := s.entry("w", RoleWitness, true, true)
	noPub := Entry{KeyID: "n", Keys: []Key{{Alg: AlgMLDSA65, Key: make([]byte, 1952)}, {Alg: "FOO-1", Key: []byte{1}}}}
	got := Inventory([]Entry{legacy, wit, noPub}, revoking([]string{AlgMLDSA87}, []string{"old"}))
	want := []InventoryRow{
		{Kid: "old", Role: RoleBuild, Alg: AlgEd25519, Family: FamilyEC, KeyBytes: 32, Revoked: true},
		{Kid: "w", Role: RoleWitness, Alg: AlgEd25519, Family: FamilyEC, KeyBytes: 32},
		{Kid: "w", Role: RoleWitness, Alg: AlgMLDSA87, Family: FamilyLattice, KeyBytes: 2592, Revoked: true},
		{Kid: "w", Role: RoleWitness, Alg: AlgSLHDSASHA2192, Family: FamilyHash, KeyBytes: 48},
		{Kid: "n", Role: RoleBuild, Alg: AlgMLDSA65, Family: FamilyLattice, KeyBytes: 1952, VerifyOnly: true},
		{Kid: "n", Role: RoleBuild, Alg: "FOO-1", KeyBytes: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Inventory:\n got %+v\nwant %+v", got, want)
	}
	if len(wit.Keys) != 2 {
		t.Fatal("Inventory changed the entry")
	}
	if rows := Inventory([]Entry{wit}, nil); len(rows) != 3 || rows[1].Revoked {
		t.Fatalf("nil policy: %+v", rows)
	}
	b, err := json.Marshal(want[4])
	if err != nil || string(b) != `{"kid":"n","role":"build","alg":"ML-DSA-65","family":"lattice","key_bytes":1952,"verify_only":true,"revoked":false}` {
		t.Fatalf("json %s %v", b, err)
	}
}
