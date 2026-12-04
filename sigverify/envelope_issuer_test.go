package sigverify

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// PurposeEnvelopeIssuer is root class with the release requirements.
func TestPurposeEnvelopeIssuer(t *testing.T) {
	p := DefaultPolicy()
	if !PurposeEnvelopeIssuer.RootClass() || !slices.Equal(p.Require[PurposeEnvelopeIssuer], p.Require[PurposeRelease]) {
		t.Fatalf("%v", p.Require[PurposeEnvelopeIssuer])
	}
	s := newSigners(t)
	full := s.entry("b", RoleBuild, true, true)
	wit := s.entry("w", RoleWitness, true, true)
	pqOnly := s.entry("m", RoleBuild, true, false)
	for name, c := range map[string]struct {
		trust []Entry
		pol   *Policy
		sigs  []Sig
		want  error
	}{
		"full triple":                      {[]Entry{full}, nil, s.sign("b", true, true, true), nil},
		"no hash signature":                {[]Entry{full}, nil, s.sign("b", true, true, false), ErrNotVerified},
		"entry without a hash key":         {[]Entry{pqOnly}, nil, s.sign("m", true, true, false), ErrNotVerified},
		"witness trusted, build alone":     {[]Entry{full, wit}, nil, s.sign("b", true, true, true), ErrNotVerified},
		"build plus witness":               {[]Entry{full, wit}, nil, cat(s.sign("b", true, true, true), s.sign("w", true, true, true)), nil},
		"revoked SLH-DSA: two families":    {[]Entry{full}, revoking([]string{AlgSLHDSASHA2192}, nil), s.sign("b", true, true, false), nil},
		"revoked two algs: below floor":    {[]Entry{full}, revoking([]string{AlgSLHDSASHA2192, AlgEd25519}, nil), s.sign("b", true, true, true), ErrBelowFloor},
		"release family unknown, implicit": {[]Entry{full}, withRelease("code"), s.sign("b", true, true, true), ErrUnknownFamily},
	} {
		_, err := Verify(c.trust, c.pol, PurposeEnvelopeIssuer, s.msg, c.sigs)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := Satisfiable([]Entry{pqOnly}, nil, PurposeEnvelopeIssuer); !errors.Is(err, ErrUnsatisfiable) {
		t.Fatalf("satisfiable without a hash key: %v", err)
	}
}

func withRelease(fams ...string) *Policy {
	p := DefaultPolicy()
	delete(p.Require, PurposeEnvelopeIssuer)
	p.Require[PurposeRelease] = append(p.Require[PurposeRelease], fams...)
	return p
}

// Policies signed before the purpose existed keep tightening the default;
// one that names it is held to it.
func TestTightensEnvelopeIssuer(t *testing.T) {
	old, err := ParsePolicy([]byte(testPolicy)) // names no envelope-issuer
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Tightens(nil); err != nil {
		t.Fatalf("old policy over the default: %v", err)
	}
	named := strings.Replace(testPolicy, `"sequence":3`, `"sequence":4`, 1)
	named = strings.Replace(named, `"loader"`, `"envelope-issuer":["ec","lattice"],"loader"`, 1)
	p, err := ParsePolicy([]byte(named))
	if err != nil {
		t.Fatal(err)
	}
	if p.Tightens(old) == nil {
		t.Fatal("dropping hash from the implicit envelope-issuer requirement accepted")
	}
	if p.Tightens(nil) == nil {
		t.Fatal("dropping hash from the default envelope-issuer requirement accepted")
	}
	full := strings.Replace(named, `"envelope-issuer":["ec","lattice"]`, `"envelope-issuer":["ec","lattice","hash"]`, 1)
	if p, _ = ParsePolicy([]byte(full)); p.Tightens(old) != nil {
		t.Fatalf("naming it at the release level: %v", p.Tightens(old))
	}
	// Leaving it implicit after naming it: release families stand in.
	if err := old.Tightens(&Policy{Sequence: 1, Require: map[Purpose][]string{PurposeEnvelopeIssuer: {FamilyEC, FamilyLattice, FamilyHash}}}); err != nil {
		t.Fatalf("implicit after named: %v", err)
	}
	if err := old.Tightens(&Policy{Sequence: 1, Require: map[Purpose][]string{PurposeEnvelopeIssuer: {FamilyEC, "x"}}}); err == nil {
		t.Fatal("implicit requirement drops a family it named")
	}
}

// An envelope issuer entry verifies envelopes and nothing else, and no trust
// file may hold one.
func TestRoleEnvelope(t *testing.T) {
	s := newSigners(t)
	iss := s.entry("iss", RoleEnvelope, true, false)
	sigs := s.sign("iss", true, true, false)
	if _, err := Verify([]Entry{iss}, nil, PurposeEnvelope, s.msg, sigs); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	if _, err := Verify([]Entry{iss}, nil, PurposeEnvelope, s.msg, sigs[:1]); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("Ed25519 alone: %v", err)
	}
	isst := s.entry("isst", RoleEnvelope, true, true)
	for _, pu := range []Purpose{PurposeRelease, PurposeEnvelopeIssuer, PurposePolicy, PurposeBoard, PurposeGrant, PurposeToken, PurposeIdentity} {
		if _, err := Verify([]Entry{isst}, nil, pu, s.msg, s.sign("isst", true, true, true)); !errors.Is(err, ErrNotVerified) {
			t.Errorf("%s: %v", pu, err)
		}
		if err := Satisfiable([]Entry{isst}, nil, pu); !errors.Is(err, ErrUnsatisfiable) {
			t.Errorf("satisfiable %s: %v", pu, err)
		}
	}
	// A build entry still verifies envelopes (unchanged behaviour).
	if _, err := Verify([]Entry{s.entry("b", RoleBuild, true, false)}, nil, PurposeEnvelope, s.msg, s.sign("b", true, true, false)); err != nil {
		t.Fatalf("build entry: %v", err)
	}
	if _, err := ParseEntries([]byte(`[{"kid":"a","role":"envelope","pub":"` + b64(32) + `"}]`)); err == nil {
		t.Fatal("trust file with an envelope entry accepted")
	}
	if rows := Inventory([]Entry{iss}, nil); len(rows) != 2 || rows[0].Role != RoleEnvelope {
		t.Fatalf("inventory %+v", rows)
	}
}
