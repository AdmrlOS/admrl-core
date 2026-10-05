package imagesig

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
)

var testNow = time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)

type fakeReg struct {
	manifests map[string]*Manifest // repo/ref
	blobs     map[string][]byte    // repo/digest
	referrers map[string][]Descriptor
}

func newFakeReg() *fakeReg {
	return &fakeReg{manifests: map[string]*Manifest{}, blobs: map[string][]byte{}, referrers: map[string][]Descriptor{}}
}

func dig(b []byte) string { s := sha256.Sum256(b); return fmt.Sprintf("sha256:%x", s) }

func (f *fakeReg) putBlob(repo string, b []byte) string {
	d := dig(b)
	f.blobs[repo+"/"+d] = b
	return d
}
func (f *fakeReg) putManifest(repo, ref string, b []byte) string {
	d := dig(b)
	m := &Manifest{Body: b, Digest: d, MediaType: "application/vnd.oci.image.manifest.v1+json"}
	f.manifests[repo+"/"+ref] = m
	f.manifests[repo+"/"+d] = m
	return d
}
func (f *fakeReg) Manifest(_ context.Context, repo, ref string) (*Manifest, error) {
	if m, ok := f.manifests[repo+"/"+ref]; ok {
		return m, nil
	}
	return nil, ErrNotFound
}
func (f *fakeReg) Blob(_ context.Context, repo, d string, max int64) ([]byte, error) {
	b, ok := f.blobs[repo+"/"+d]
	if !ok {
		return nil, ErrNotFound
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("too big")
	}
	return b, nil
}
func (f *fakeReg) Referrers(_ context.Context, repo, d, _ string) ([]Descriptor, error) {
	return f.referrers[repo+"/"+d], nil
}

const repo = "example.com/app"

var imgDigest = "sha256:" + strings.Repeat("ab", 32)

func pubPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func cosignSign(t *testing.T, reg *fakeReg, digest string, sign func(payload []byte) []byte) {
	t.Helper()
	payload := []byte(fmt.Sprintf(`{"critical":{"identity":{"docker-reference":"%s"},"image":{"docker-manifest-digest":"%s"},"type":"cosign container image signature"},"optional":null}`, repo, digest))
	pd := reg.putBlob(repo, payload)
	man, _ := json.Marshal(ociManifest{Layers: []Descriptor{{
		MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: pd, Size: int64(len(payload)),
		Annotations: map[string]string{cosignSigAnnotation: base64.StdEncoding.EncodeToString(sign(payload))},
	}}})
	reg.putManifest(repo, strings.Replace(digest, ":", "-", 1)+".sig", man)
}

func TestCosignECDSAAndEd25519(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	cases := map[string]struct {
		pub  crypto.PublicKey
		sign func([]byte) []byte
	}{
		"ecdsa": {&ec.PublicKey, func(p []byte) []byte {
			h := sha256.Sum256(p)
			s, _ := ecdsa.SignASN1(rand.Reader, ec, h[:])
			return s
		}},
		"ed25519": {edPub, func(p []byte) []byte { return ed25519.Sign(edPriv, p) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			reg := newFakeReg()
			cosignSign(t, reg, imgDigest, c.sign)
			pol := &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{{Name: "ci", PublicKey: pubPEM(t, c.pub)}}}
			res, err := Verify(context.Background(), reg, repo, []string{imgDigest}, pol, testNow)
			if err != nil || res.Format != FormatCosign || res.Signer != "ci" {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestCosignRejections(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signEC := func(k *ecdsa.PrivateKey) func([]byte) []byte {
		return func(p []byte) []byte { h := sha256.Sum256(p); s, _ := ecdsa.SignASN1(rand.Reader, k, h[:]); return s }
	}
	pol := &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{{PublicKey: pubPEM(t, &ec.PublicKey)}}}
	ctx := context.Background()

	t.Run("unsigned", func(t *testing.T) {
		_, err := Verify(ctx, newFakeReg(), repo, []string{imgDigest}, pol, testNow)
		if !errors.Is(err, ErrNoSignature) {
			t.Fatalf("want ErrNoSignature, got %v", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		reg := newFakeReg()
		cosignSign(t, reg, imgDigest, signEC(other))
		_, err := Verify(ctx, reg, repo, []string{imgDigest}, pol, testNow)
		if !errors.Is(err, ErrUntrusted) {
			t.Fatalf("want ErrUntrusted, got %v", err)
		}
	})
	t.Run("signature for another digest replayed on this tag", func(t *testing.T) {
		reg := newFakeReg()
		otherDigest := "sha256:" + strings.Repeat("cd", 32)
		cosignSign(t, reg, otherDigest, signEC(ec))
		// attacker copies the valid signature manifest under the victim digest's .sig tag
		reg.manifests[repo+"/"+strings.Replace(imgDigest, ":", "-", 1)+".sig"] = reg.manifests[repo+"/"+strings.Replace(otherDigest, ":", "-", 1)+".sig"]
		_, err := Verify(ctx, reg, repo, []string{imgDigest}, pol, testNow)
		if !errors.Is(err, ErrUntrusted) {
			t.Fatalf("want ErrUntrusted, got %v", err)
		}
	})
	t.Run("tampered payload blob", func(t *testing.T) {
		reg := newFakeReg()
		cosignSign(t, reg, imgDigest, signEC(ec))
		for k := range reg.blobs {
			reg.blobs[k] = append([]byte(nil), []byte(`{"tampered":true}`)...)
		}
		_, err := Verify(ctx, reg, repo, []string{imgDigest}, pol, testNow)
		if err == nil {
			t.Fatal("tampered payload accepted")
		}
	})
	t.Run("not required is a no-op", func(t *testing.T) {
		res, err := Verify(ctx, newFakeReg(), repo, []string{imgDigest}, &container.SignaturePolicy{}, testNow)
		if err != nil || res != nil {
			t.Fatalf("res=%v err=%v", res, err)
		}
	})
	t.Run("second digest (platform manifest) signed", func(t *testing.T) {
		reg := newFakeReg()
		child := "sha256:" + strings.Repeat("ef", 32)
		cosignSign(t, reg, child, signEC(ec))
		res, err := Verify(ctx, reg, repo, []string{imgDigest, child}, pol, testNow)
		if err != nil || res.Digest != child {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
	t.Run("malformed digest", func(t *testing.T) {
		if _, err := Verify(ctx, newFakeReg(), repo, []string{"latest"}, pol, testNow); err == nil {
			t.Fatal("accepted a tag as digest")
		}
	})
}

// ---- Notation ----

type pki struct {
	caPEM   string
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	leaf    *x509.Certificate
	leafKey *ecdsa.PrivateKey
	leafDER []byte
}

func newPKI(t *testing.T, notBefore, notAfter time.Time) *pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"Acme"}},
		NotBefore: notBefore.Add(-time.Hour * 24 * 365), NotAfter: notAfter.Add(time.Hour * 24 * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ci", Organization: []string{"Acme"}},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	return &pki{
		caPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		caCert: caCert, caKey: caKey, leaf: leaf, leafKey: leafKey, leafDER: leafDER,
	}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type nOpt struct {
	scheme  string
	authT   string
	expiry  string
	digest  string
	alg     string
	crit    []string
	corrupt bool
}

func notationSign(t *testing.T, reg *fakeReg, p *pki, signedDigest string, o nOpt) {
	t.Helper()
	if o.scheme == "" {
		o.scheme = schemeX509
	}
	if o.digest == "" {
		o.digest = signedDigest
	}
	if o.alg == "" {
		o.alg = "ES256"
	}
	prot := map[string]any{
		"alg": o.alg, "cty": notationPayloadCty,
		hdrScheme: o.scheme, hdrSigTime: testNow.Format(time.RFC3339),
	}
	crit := []string{hdrScheme, hdrSigTime}
	if o.authT != "" {
		prot[hdrAuthTime] = o.authT
		crit = append(crit, hdrAuthTime)
	}
	if o.expiry != "" {
		prot[hdrExpiry] = o.expiry
		crit = append(crit, hdrExpiry)
	}
	crit = append(crit, o.crit...)
	prot["crit"] = crit
	pj, _ := json.Marshal(prot)
	payload, _ := json.Marshal(map[string]any{"targetArtifact": map[string]any{
		"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": o.digest, "size": 1}})
	protB, payB := b64u(pj), b64u(payload)
	h := sha256.Sum256([]byte(protB + "." + payB))
	r, s, _ := ecdsa.Sign(rand.Reader, p.leafKey, h[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	if o.corrupt {
		sig[0] ^= 0xff
	}
	env, _ := json.Marshal(map[string]any{
		"payload": payB, "protected": protB, "signature": b64u(sig),
		"header": map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(p.leafDER)}},
	})
	ed := reg.putBlob(repo, env)
	man, _ := json.Marshal(ociManifest{Layers: []Descriptor{{MediaType: notationJWSMediaType, Digest: ed, Size: int64(len(env))}}})
	md := reg.putManifest(repo, "sigmanifest-"+ed, man)
	reg.referrers[repo+"/"+signedDigest] = append(reg.referrers[repo+"/"+signedDigest], Descriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: md, ArtifactType: notationArtifactType})
}

func notationPol(p *pki, ids ...string) *container.SignaturePolicy {
	return &container.SignaturePolicy{Required: true, Notation: &container.NotationTrust{CACerts: []string{p.caPEM}, TrustedIdentities: ids}}
}

func TestNotation(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	subject := p.leaf.Subject.String()

	t.Run("valid", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{})
		res, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, subject), testNow)
		if err != nil || res.Format != FormatNotation || res.Signer != subject {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
	t.Run("wildcard identity", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), testNow); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong identity", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{})
		_, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "CN=someone-else"), testNow)
		if !errors.Is(err, ErrUntrusted) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("untrusted CA", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{})
		other := newPKI(t, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
		_, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(other, "*"), testNow)
		if !errors.Is(err, ErrUntrusted) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("corrupted signature", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{corrupt: true})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), testNow); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("payload names another digest", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{digest: "sha256:" + strings.Repeat("cd", 32)})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), testNow); err == nil {
			t.Fatal("accepted signature for different digest")
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		if _, err := Verify(ctx, newFakeReg(), repo, []string{imgDigest}, notationPol(p, "*"), testNow); !errors.Is(err, ErrNoSignature) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("expired certificate", func(t *testing.T) {
		old := newPKI(t, testNow.Add(-72*time.Hour), testNow.Add(-48*time.Hour))
		reg := newFakeReg()
		notationSign(t, reg, old, imgDigest, nOpt{})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(old, "*"), testNow); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("signingAuthority validates cert at authentic time", func(t *testing.T) {
		old := newPKI(t, testNow.Add(-72*time.Hour), testNow.Add(-48*time.Hour))
		reg := newFakeReg()
		notationSign(t, reg, old, imgDigest, nOpt{scheme: schemeAuthority, authT: testNow.Add(-60 * time.Hour).Format(time.RFC3339)})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(old, "*"), testNow); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("expired signature", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{expiry: testNow.Add(-time.Hour).Format(time.RFC3339)})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), testNow); err == nil {
			t.Fatal("accepted expired signature")
		}
	})
	t.Run("unknown critical header", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{crit: []string{"io.example.unknown"}})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), testNow); err == nil {
			t.Fatal("accepted unknown critical header")
		}
	})
	t.Run("unset clock fails closed", func(t *testing.T) {
		reg := newFakeReg()
		notationSign(t, reg, p, imgDigest, nOpt{})
		if _, err := Verify(ctx, reg, repo, []string{imgDigest}, notationPol(p, "*"), time.Unix(0, 0)); err == nil {
			t.Fatal("verified with 1970 clock")
		}
	})
}

func TestEitherFormatSatisfiesPolicy(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := newPKI(t, testNow.Add(-24*time.Hour), testNow.Add(24*time.Hour))
	pol := notationPol(p, "*")
	pol.CosignKeys = []container.CosignKey{{Name: "k", PublicKey: pubPEM(t, &ec.PublicKey)}}
	reg := newFakeReg()
	notationSign(t, reg, p, imgDigest, nOpt{})
	res, err := Verify(context.Background(), reg, repo, []string{imgDigest}, pol, testNow)
	if err != nil || res.Format != FormatNotation {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestValidatePolicyAndMerge(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key := container.CosignKey{Name: "k", PublicKey: pubPEM(t, &ec.PublicKey)}
	p := newPKI(t, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	bad := []*container.SignaturePolicy{
		{Required: true},
		{Required: true, CosignKeys: []container.CosignKey{{PublicKey: "nope"}}},
		{Required: true, Notation: &container.NotationTrust{CACerts: []string{p.caPEM}}},
		{Notation: &container.NotationTrust{CACerts: []string{"garbage"}, TrustedIdentities: []string{"*"}}},
	}
	for i, b := range bad {
		if err := ValidatePolicy(b); !errors.Is(err, ErrPolicy) {
			t.Errorf("bad[%d]: got %v", i, err)
		}
	}
	for _, g := range []*container.SignaturePolicy{nil, {}, {Required: true, CosignKeys: []container.CosignKey{key}}, notationPol(p, "*")} {
		if err := ValidatePolicy(g); err != nil {
			t.Errorf("good policy rejected: %v", err)
		}
	}

	org := &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{key}}
	cfg := &container.SignaturePolicy{Notation: &container.NotationTrust{CACerts: []string{p.caPEM}, TrustedIdentities: []string{"*"}}}
	m := Merge(org, nil, cfg)
	if !m.Required || len(m.CosignKeys) != 0 || m.Notation == nil {
		t.Fatalf("merge: required ORed, roots from most specific: %+v", m)
	}
	// a config cannot switch the requirement off
	if m2 := Merge(org, &container.SignaturePolicy{Required: false}); !m2.Required || len(m2.CosignKeys) != 1 {
		t.Fatalf("merge relaxed: %+v", m2)
	}
	if Merge(nil, nil) != nil {
		t.Fatal("merge of nothing should be nil")
	}
	if Fingerprint(org) == Fingerprint(cfg) || Fingerprint(org) != Fingerprint(org) {
		t.Fatal("fingerprint unstable or colliding")
	}
}
