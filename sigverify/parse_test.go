package sigverify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func b64(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }

func TestParseEntriesLegacy(t *testing.T) {
	// The shape of today's agent trust files.
	in := `[
  {"kid": "gh-staging-v1", "pub": "L_nf74ZVxAxQWfikApRNQHCbZR5pAPziOP1hO0mv5eE"},
  {"kid": "board-custom-staging-v1", "pub": "7llrGftUrpsXkBjflk75Jl4WwoiB64QaVCkuWuJghP4"}
]`
	es, err := ParseEntries([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].KeyID != "gh-staging-v1" || len(es[0].Pub) != 32 || es[0].Keys != nil || es[0].role() != RoleBuild {
		t.Fatalf("%+v", es)
	}
	out, err := json.Marshal(es[0])
	if err != nil || string(out) != `{"kid":"gh-staging-v1","pub":"L_nf74ZVxAxQWfikApRNQHCbZR5pAPziOP1hO0mv5eE"}` {
		t.Fatalf("%s %v", out, err)
	}
	if es, err := ParseEntries([]byte(`[]`)); err != nil || len(es) != 0 {
		t.Fatalf("empty set: %v", err)
	}
}

func TestParseEntriesNewShape(t *testing.T) {
	in := `[{"kid":"b","role":"build","pub":"` + b64(32) + `","keys":[{"alg":"ML-DSA-87","key":"` + b64(2592) + `"},{"alg":"SLH-DSA-SHA2-192s","key":"` + b64(48) + `"}]},
{"kid":"w","role":"witness","keys":[{"alg":"SLH-DSA-SHA2-192s","key":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 48)) + `"}]}]`
	es, err := ParseEntries([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || len(es[0].Keys) != 2 || len(es[0].Keys[0].Key) != 2592 || es[1].role() != RoleWitness || es[1].Pub != nil {
		t.Fatalf("%+v", es)
	}
	out, _ := json.Marshal(es)
	back, err := ParseEntries(out)
	if err != nil || len(back) != 2 || string(back[0].Keys[1].Key) != string(es[0].Keys[1].Key) {
		t.Fatalf("round trip: %v", err)
	}
	if strings.ContainsAny(string(out), "=+/") {
		t.Fatalf("not unpadded base64url: %s", out)
	}
}

func TestParseEntriesRefuses(t *testing.T) {
	pub := `"pub":"` + b64(32) + `"`
	key := func(alg string, n int) string { return `{"alg":"` + alg + `","key":"` + b64(n) + `"}` }
	for name, in := range map[string]string{
		"duplicate kid":      `[{"kid":"a",` + pub + `},{"kid":"a",` + pub + `}]`,
		"one key, two kids":  `[{"kid":"a",` + pub + `},{"kid":"b","role":"witness",` + pub + `}]`,
		"empty kid":          `[{"kid":"",` + pub + `}]`,
		"space in kid":       `[{"kid":"a b",` + pub + `}]`,
		"no keys":            `[{"kid":"a"}]`,
		"short pub":          `[{"kid":"a","pub":"` + b64(31) + `"}]`,
		"std base64 pub":     `[{"kid":"a","pub":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}]`,
		"unknown role":       `[{"kid":"a","role":"root",` + pub + `}]`,
		"unknown alg":        `[{"kid":"a",` + pub + `,"keys":[` + key("RSA", 32) + `]}]`,
		"ML-DSA-65 in keys":  `[{"kid":"a",` + pub + `,"keys":[` + key(AlgMLDSA65, 1952) + `]}]`,
		"Ed25519 in keys":    `[{"kid":"a","keys":[` + key(AlgEd25519, 32) + `]}]`,
		"wrong ML-DSA size":  `[{"kid":"a",` + pub + `,"keys":[` + key(AlgMLDSA87, 1952) + `]}]`,
		"wrong SLH-DSA size": `[{"kid":"a",` + pub + `,"keys":[` + key(AlgSLHDSASHA2192, 64) + `]}]`,
		"duplicate alg":      `[{"kid":"a",` + pub + `,"keys":[` + key(AlgMLDSA87, 2592) + `,` + key(AlgMLDSA87, 2592) + `]}]`,
		"unknown field":      `[{"kid":"a",` + pub + `,"mldsa65":"x"}]`,
		"trailing data":      `[{"kid":"a",` + pub + `}] []`,
		"not a list":         `{"kid":"a"}`,
		"too large":          `[` + strings.Repeat(" ", MaxEntriesSize) + `]`,
		"too many entries":   `[` + strings.TrimSuffix(strings.Repeat(`{"kid":"x",`+pub+`},`, MaxEntries+1), ",") + `]`,
	} {
		if _, err := ParseEntries([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const testPolicy = `{"schema":"admiral.crypto-policy/v1","sequence":3,
"require":{"release":["ec","lattice","hash"],"board":["ec","lattice","hash"],"policy":["ec","lattice","hash"],
"grant":["ec","lattice"],"token":["ec","lattice"],"identity":["ec","lattice"],"envelope":["ec","lattice"],"loader":["ec","lattice","hash"]},
"revoked":{"algs":["ML-DSA-65"],"kids":["gh-staging-v1"]}}`

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if p.Sequence != 3 || len(p.Require[PurposeRelease]) != 3 || len(p.Require["loader"]) != 3 || p.Revoked.Kids[0] != "gh-staging-v1" {
		t.Fatalf("%+v", p)
	}
	if err := p.Tightens(nil); err != nil {
		t.Fatalf("tightens the default: %v", err)
	}
	for name, in := range map[string]string{
		"schema":            strings.Replace(testPolicy, "crypto-policy/v1", "crypto-policy/v2", 1),
		"unknown field":     strings.Replace(testPolicy, `"sequence":3`, `"sequence":3,"x":1`, 1),
		"duplicate family":  strings.Replace(testPolicy, `"grant":["ec","lattice"]`, `"grant":["ec","ec"]`, 1),
		"empty family":      strings.Replace(testPolicy, `"grant":["ec","lattice"]`, `"grant":["ec",""]`, 1),
		"duplicate revoked": strings.Replace(testPolicy, `["ML-DSA-65"]`, `["ML-DSA-65","ML-DSA-65"]`, 1),
		"negative sequence": strings.Replace(testPolicy, `"sequence":3`, `"sequence":-1`, 1),
		"trailing data":     testPolicy + "{}",
		"json":              `{`,
		"too large":         testPolicy + strings.Repeat(" ", MaxPolicySize),
	} {
		if _, err := ParsePolicy([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if p.Sequence != 0 || p.Schema != PolicySchema || len(p.Revoked.Algs)+len(p.Revoked.Kids) != 0 {
		t.Fatalf("%+v", p)
	}
	for _, pu := range []Purpose{PurposeRelease, PurposeBoard, PurposePolicy} {
		if len(p.Require[pu]) != 3 || !pu.RootClass() {
			t.Errorf("%s: %v", pu, p.Require[pu])
		}
	}
	for _, pu := range []Purpose{PurposeGrant, PurposeToken, PurposeIdentity, PurposeEnvelope} {
		if len(p.Require[pu]) != 2 || pu.RootClass() {
			t.Errorf("%s: %v", pu, p.Require[pu])
		}
	}
	// Each call is a fresh copy.
	p.Require[PurposeRelease][0] = "x"
	if DefaultPolicy().Require[PurposeRelease][0] != FamilyEC {
		t.Fatal("DefaultPolicy shares state")
	}
}

func TestTightens(t *testing.T) {
	prev, err := ParsePolicy([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	next := func(mut func(p *Policy)) *Policy {
		p, _ := ParsePolicy([]byte(testPolicy))
		p.Sequence = 4
		mut(p)
		return p
	}
	ok := map[string]*Policy{
		"same content, higher sequence": next(func(p *Policy) {}),
		"adds a family":                 next(func(p *Policy) { p.Require[PurposeGrant] = append(p.Require[PurposeGrant], FamilyHash) }),
		"adds a purpose":                next(func(p *Policy) { p.Require["new"] = []string{FamilyEC} }),
		"revokes an alg":                next(func(p *Policy) { p.Revoked.Algs = append(p.Revoked.Algs, AlgSLHDSASHA2192) }),
		"revokes a kid":                 next(func(p *Policy) { p.Revoked.Kids = append(p.Revoked.Kids, "x") }),
	}
	for name, p := range ok {
		if err := p.Tightens(prev); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := map[string]*Policy{
		"same sequence":   next(func(p *Policy) { p.Sequence = 3 }),
		"lower sequence":  next(func(p *Policy) { p.Sequence = 2 }),
		"drops a family":  next(func(p *Policy) { p.Require[PurposeRelease] = []string{FamilyEC, FamilyLattice} }),
		"drops a purpose": next(func(p *Policy) { delete(p.Require, "loader") }),
		"un-revokes alg":  next(func(p *Policy) { p.Revoked.Algs = nil }),
		"un-revokes kid":  next(func(p *Policy) { p.Revoked.Kids = []string{"other"} }),
	}
	for name, p := range refused {
		if p.Tightens(prev) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The first stored policy must tighten the compiled floor.
	below := &Policy{Schema: PolicySchema, Sequence: 1, Require: map[Purpose][]string{PurposeRelease: {FamilyEC}}}
	if below.Tightens(nil) == nil {
		t.Fatal("policy below the compiled floor accepted over the default")
	}
	if (*Policy)(nil).Tightens(prev) == nil {
		t.Fatal("nil policy accepted")
	}
}

func FuzzParseEntries(f *testing.F) {
	f.Add([]byte(`[{"kid":"a","pub":"` + b64(32) + `"}]`))
	f.Add([]byte(`[{"kid":"b","role":"witness","pub":"` + b64(32) + `","keys":[{"alg":"SLH-DSA-SHA2-192s","key":"` + b64(48) + `"}]}]`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, in []byte) {
		es, err := ParseEntries(in)
		if err != nil {
			return
		}
		// Whatever parses must re-encode and parse again.
		out, err := json.Marshal(es)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseEntries(out); err != nil {
			t.Fatalf("re-parse: %v (%s)", err, out)
		}
	})
}

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(testPolicy))
	f.Add([]byte(`{"schema":"admiral.crypto-policy/v1","sequence":1,"require":{},"revoked":{}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := ParsePolicy(in)
		if err != nil {
			return
		}
		_ = p.Tightens(DefaultPolicy())
		_ = DefaultPolicy().Tightens(p)
	})
}
