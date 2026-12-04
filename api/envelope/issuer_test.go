package envelope

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

func TestParseIssuer(t *testing.T) {
	k := newKeypair(t, "env-test-1")
	good := string(mustJSON(t, testIssuer(k)))
	c, err := ParseIssuer([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.KID != "env-test-1" || c.Serial != 1 || c.Enforce || !c.NotBefore.Equal(t0) {
		t.Fatalf("%+v", c)
	}
	e := c.Entry()
	if e.Role != sigverify.RoleEnvelope || len(e.Pub) != 32 || len(e.Keys) != 1 || e.Keys[0].Alg != sigverify.AlgMLDSA87 {
		t.Fatalf("entry %+v", e)
	}
	if !c.Current(t0) || c.Current(t0.Add(-time.Second)) || c.Current(c.NotAfter) || !c.Current(c.NotAfter.Add(-time.Second)) {
		t.Fatal("Current bounds")
	}

	edKey := `{"alg":"Ed25519","key":"` + b64u(k.keys()[0].Key) + `"}`
	mlKey := `{"alg":"ML-DSA-87","key":"` + b64u(k.keys()[1].Key) + `"}`
	keysPart := `"keys":[` + edKey + `,` + mlKey + `]`
	if !strings.Contains(good, keysPart) {
		t.Fatalf("fixture shape: %s", good)
	}
	rep := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("fixture lacks %s", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	at35 := rep(`"not_after":"2027-01-04T00:00:00Z"`, `"not_after":"2027-01-09T00:00:00Z"`)
	if _, err := ParseIssuer([]byte(at35)); err != nil {
		t.Fatalf("35 days: %v", err)
	}
	kid64 := rep(`"kid":"env-test-1"`, `"kid":"`+strings.Repeat("k", MaxKID)+`"`)
	if _, err := ParseIssuer([]byte(kid64)); err != nil {
		t.Fatalf("64-byte kid: %v", err)
	}
	enforced := rep(`"enforce":false`, `"enforce":true`)
	if c, err := ParseIssuer([]byte(enforced)); err != nil || !c.Enforce {
		t.Fatalf("enforce: %v", err)
	}

	for name, in := range map[string]string{
		"schema":             rep(`envelope-issuer/v1`, `envelope-issuer/v2`),
		"unknown field":      rep(`"serial":1`, `"serial":1,"x":1`),
		"unknown key field":  rep(edKey, strings.TrimSuffix(edKey, "}")+`,"x":1}`),
		"duplicate member":   rep(`"serial":1`, `"serial":1,"serial":2`),
		"duplicate in key":   rep(edKey, strings.TrimSuffix(edKey, "}")+`,"alg":"Ed25519"}`),
		"missing enforce":    rep(`"enforce":false,`, ``),
		"missing serial":     rep(`"serial":1,`, ``),
		"trailing data":      good + "{}",
		"trailing garbage":   good + "x",
		"not an object":      `[` + good + `]`,
		"json":               `{`,
		"too large":          good + strings.Repeat(" ", MaxIssuerSize),
		"serial 0":           rep(`"serial":1`, `"serial":0`),
		"negative serial":    rep(`"serial":1`, `"serial":-1`),
		"kid 65 bytes":       rep(`"kid":"env-test-1"`, `"kid":"`+strings.Repeat("k", MaxKID+1)+`"`),
		"kid with a space":   rep(`"kid":"env-test-1"`, `"kid":"env test"`),
		"empty kid":          rep(`"kid":"env-test-1"`, `"kid":""`),
		"lifetime 35d+1s":    rep(`"not_after":"2027-01-04T00:00:00Z"`, `"not_after":"2027-01-09T00:00:01Z"`),
		"lifetime zero":      rep(`"not_after":"2027-01-04T00:00:00Z"`, `"not_after":"2026-12-05T00:00:00Z"`),
		"lifetime negative":  rep(`"not_after":"2027-01-04T00:00:00Z"`, `"not_after":"2026-12-04T00:00:00Z"`),
		"bad time":           rep(`"2026-12-05T00:00:00Z"`, `"yesterday"`),
		"one key":            rep(keysPart, `"keys":[`+edKey+`]`),
		"no keys":            rep(keysPart, `"keys":[]`),
		"null keys":          rep(keysPart, `"keys":null`),
		"three keys":         rep(keysPart, `"keys":[`+edKey+`,`+mlKey+`,`+mlKey+`]`),
		"two Ed25519":        rep(keysPart, `"keys":[`+edKey+`,`+edKey+`]`),
		"two ML-DSA-87":      rep(keysPart, `"keys":[`+mlKey+`,`+mlKey+`]`),
		"ML-DSA-65":          rep(mlKey, `{"alg":"ML-DSA-65","key":"`+b64u(make([]byte, 1952))+`"}`),
		"SLH-DSA":            rep(mlKey, `{"alg":"SLH-DSA-SHA2-192s","key":"`+b64u(make([]byte, 48))+`"}`),
		"short Ed25519":      rep(edKey, `{"alg":"Ed25519","key":"`+b64u(make([]byte, 31))+`"}`),
		"short ML-DSA-87":    rep(mlKey, `{"alg":"ML-DSA-87","key":"`+b64u(make([]byte, 2591))+`"}`),
		"padded base64url":   rep(edKey, `{"alg":"Ed25519","key":"`+b64u(make([]byte, 32))+`="}`),
		"key not a string":   rep(edKey, `{"alg":"Ed25519","key":1}`),
		"serial not integer": rep(`"serial":1`, `"serial":1.5`),
	} {
		if _, err := ParseIssuer([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifyIssuer(t *testing.T) {
	root, other, k := newKeypair(t, "root-test-1"), newKeypair(t, "root-test-2"), newKeypair(t, "env-test-1")
	cert := mustJSON(t, testIssuer(k))
	trust := []sigverify.Entry{root.rootEntry()}
	pol := testPolicy()
	d := &IssuerDelivery{Cert: cert, Signatures: root.sign(t, cert)}
	if c, err := VerifyIssuer(trust, pol, d); err != nil || c.KID != k.kid {
		t.Fatalf("%v", err)
	}
	notCert := []byte(`{"schema":"x"}`)
	for name, c := range map[string]*IssuerDelivery{
		"nil":                  nil,
		"no signatures":        {Cert: cert},
		"no cert":              {Signatures: d.Signatures},
		"too many signatures":  {Cert: cert, Signatures: make([]sigverify.Sig, sigverify.MaxSigs+1)},
		"cert too large":       {Cert: make([]byte, MaxIssuerSize+1), Signatures: d.Signatures},
		"signed by another":    {Cert: cert, Signatures: other.sign(t, cert)},
		"Ed25519 alone":        {Cert: cert, Signatures: d.Signatures[:1]},
		"cert changed":         {Cert: append(append([]byte{}, cert...), ' '), Signatures: d.Signatures},
		"signed, not a cert":   {Cert: notCert, Signatures: root.sign(t, notCert)},
		"signed by the issuer": {Cert: cert, Signatures: k.sign(t, cert)},
	} {
		if _, err := VerifyIssuer(trust, pol, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The issuer entry cannot sign its own certificate or anything root class.
	self := testIssuer(k).Entry()
	if _, err := VerifyIssuer([]sigverify.Entry{self}, pol, &IssuerDelivery{Cert: cert, Signatures: k.sign(t, cert)}); !errors.Is(err, sigverify.ErrNotVerified) {
		t.Fatalf("self-signed: %v", err)
	}
	// With a witness trusted, a root-class certificate needs both roles.
	wit := newKeypair(t, "wit-test-1").rootEntry()
	wit.Role = sigverify.RoleWitness
	if _, err := VerifyIssuer(append(trust, wit), pol, d); err == nil {
		t.Fatal("build signature alone accepted with a witness trusted")
	}
}

func TestIssuerDeliveryValidate(t *testing.T) {
	sigs := placeholderSigs
	for name, c := range map[string]struct {
		d  IssuerDelivery
		ok bool
	}{
		"cert at the cap":   {IssuerDelivery{Cert: make([]byte, MaxIssuerSize), Signatures: sigs}, true},
		"cert over the cap": {IssuerDelivery{Cert: make([]byte, MaxIssuerSize+1), Signatures: sigs}, false},
		"sigs at the cap":   {IssuerDelivery{Cert: []byte("c"), Signatures: make([]sigverify.Sig, sigverify.MaxSigs)}, true},
		"no cert":           {IssuerDelivery{Signatures: sigs}, false},
		"no sigs":           {IssuerDelivery{Cert: []byte("c")}, false},
	} {
		if err := c.d.Validate(); (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrMalformed)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func b64u(b []byte) string {
	s, _ := sigverify.Base64URL(b).MarshalJSON()
	return strings.Trim(string(s), `"`)
}
