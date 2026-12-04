package envelope

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// golden compares got with testdata/name (rewritten with -update).
func golden(t *testing.T, name string, got []byte) []byte {
	t.Helper()
	path := "testdata/" + name
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s drift; run go test ./api/envelope -run %s -update\n got %s", path, t.Name(), got)
	}
	return want
}

func hexLine(b []byte) []byte { return []byte(hex.EncodeToString(b) + "\n") }

func unhex(t *testing.T, b []byte) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// placeholderSigs pin the encoding, not a key.
var placeholderSigs = []sigverify.Sig{
	{Alg: sigverify.AlgEd25519, KeyID: "env-test-1", Sig: []byte{1, 2, 3, 4}},
	{Alg: sigverify.AlgMLDSA87, KeyID: "env-test-1", Sig: []byte{5, 6, 7, 8}},
}

func TestStatementGolden(t *testing.T) {
	for name, s := range map[string]Statement{"statement-push.cbor.hex": pushStatement(), "statement-reply.cbor.hex": replyStatement()} {
		t.Run(name, func(t *testing.T) {
			b, err := EncodeStatement(&s)
			if err != nil {
				t.Fatal(err)
			}
			raw := unhex(t, golden(t, name, hexLine(b)))
			got, err := ParseStatement(raw)
			if err != nil || !reflect.DeepEqual(*got, s) {
				t.Fatalf("parse: %+v %v", got, err)
			}
		})
	}
	// Integer keys 1..7 in order: plain cbor.Marshal agrees with core
	// deterministic, so a backend using either gets the same bytes.
	s := replyStatement()
	a, _ := EncodeStatement(&s)
	if b, _ := cbor.Marshal(&s); !bytes.Equal(a, b) {
		t.Fatalf("default encoding differs: %x vs %x", b, a)
	}
}

func TestEnvelopeGolden(t *testing.T) {
	s := pushStatement()
	st, _ := EncodeStatement(&s)
	e := Envelope{Statement: st, Signatures: placeholderSigs, KID: "env-test-1"}
	b, err := Encode(&e)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(t, golden(t, "envelope.cbor.hex", hexLine(b)))
	got, err := Parse(raw)
	if err != nil || !reflect.DeepEqual(*got, e) {
		t.Fatalf("parse: %+v %v", got, err)
	}
	h := EncodeHeader(raw)
	if strings.ContainsAny(h, "=+/") {
		t.Fatalf("header not unpadded base64url: %s", h)
	}
	if back, err := DecodeHeader(h); err != nil || !bytes.Equal(back, raw) {
		t.Fatalf("header round trip: %v", err)
	}
	for name, v := range map[string]string{
		"empty": "", "newline only": "\n", "inner newline": h[:8] + "\r\n" + h[8:], "padded": EncodeHeader(raw[:1]) + "==",
		"std alphabet": strings.NewReplacer("-", "+", "_", "/").Replace(h) + "+", "too long": strings.Repeat("A", MaxHeaderSize+1),
	} {
		if _, err := DecodeHeader(v); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEnvelopedGolden(t *testing.T) {
	env := unhex(t, readGolden(t, "envelope.cbor.hex"))
	e := Enveloped{Body: testBody, Envelope: env}
	b, err := EncodeEnveloped(&e)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(t, golden(t, "enveloped.cbor.hex", hexLine(b)))
	got, err := ParseEnveloped(raw)
	if err != nil || !reflect.DeepEqual(*got, e) {
		t.Fatalf("parse: %+v %v", got, err)
	}
}

// readGolden reads a golden file another test owns.
func readGolden(t *testing.T, name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const goldenCert = `{"schema":"admiral.envelope-issuer/v1","kid":"env-test-1","serial":1,"not_before":"2026-12-05T00:00:00Z","not_after":"2027-01-04T00:00:00Z","enforce":false,"keys":[]}`

func TestIssuerDeliveryGolden(t *testing.T) {
	d := IssuerDelivery{Cert: []byte(goldenCert), Signatures: placeholderSigs}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := cbor.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(t, golden(t, "issuer-delivery.cbor.hex", hexLine(b)))
	var got IssuerDelivery
	if err := cbor.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("cbor: %+v %v", got, err)
	}
	// JSON is the backend's ENVELOPE_ISSUER_CERT form: cert in unpadded
	// base64url, signatures as sigverify.Sig.
	j := mustJSON(t, &d)
	if !bytes.HasPrefix(j, []byte(`{"cert":"eyJzY2hlbWEiOiJhZG1pcmFsLmVudmVsb3BlLWlzc3Vlci92MSIs`)) ||
		!bytes.HasSuffix(j, []byte(`"signatures":[{"alg":"Ed25519","kid":"env-test-1","sig":"AQIDBA=="},{"alg":"ML-DSA-87","kid":"env-test-1","sig":"BQYHCA=="}]}`)) {
		t.Fatalf("json %s", j)
	}
	got = IssuerDelivery{}
	if err := json.Unmarshal(j, &got); err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("json round trip: %v", err)
	}
}

// signedExample is testdata/signed-example.json: a complete vector another
// implementation can check without this package's test keys.
type signedExample struct {
	RootTrust      []sigverify.Entry `json:"root_trust"`
	Policy         *sigverify.Policy `json:"policy"`
	Issuer         IssuerDelivery    `json:"issuer"`
	IssuerCBOR     string            `json:"issuer_delivery_cbor_hex"`
	DeviceID       string            `json:"device_id"`
	Now            int64             `json:"now"`
	Body           string            `json:"body_hex"`
	PushSubject    string            `json:"push_subject"`
	PushEnvelope   string            `json:"push_envelope_cbor_hex"`
	PushHeader     string            `json:"push_header"`
	Request        string            `json:"onboard_request_hex"`
	OnboardReplyCT string            `json:"onboard_content_type"`
	OnboardReply   string            `json:"onboard_enveloped_cbor_hex"`
}

func buildSignedExample(t *testing.T) signedExample {
	root, iss := newKeypair(t, "root-test-1"), newKeypair(t, "env-test-1")
	cert := mustJSON(t, testIssuer(iss))
	d := IssuerDelivery{Cert: cert, Signatures: root.sign(t, cert)}
	dc, err := cbor.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	push := sealStatement(t, iss, pushStatement())
	onboard := Statement{Subject: SubjectOnboard, DeviceID: "dev-1", IssuedAt: t0.Unix(), Expires: t0.Unix() + ReplyLifetime,
		Nonce: testNonce(0x20), Payload: Hash(testBody), Request: Hash(testReq)}
	reply, err := EncodeEnveloped(&Enveloped{Body: testBody, Envelope: sealStatement(t, iss, onboard)})
	if err != nil {
		t.Fatal(err)
	}
	return signedExample{
		RootTrust: []sigverify.Entry{root.rootEntry()}, Policy: testPolicy(), Issuer: d, IssuerCBOR: hex.EncodeToString(dc),
		DeviceID: "dev-1", Now: t0.Unix() + 60, Body: hex.EncodeToString(testBody),
		PushSubject: "cmd.dev-1.desired", PushEnvelope: hex.EncodeToString(push), PushHeader: EncodeHeader(push),
		Request: hex.EncodeToString(testReq), OnboardReplyCT: ContentType, OnboardReply: hex.EncodeToString(reply),
	}
}

func TestSignedExample(t *testing.T) {
	b, err := json.MarshalIndent(buildSignedExample(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	raw := golden(t, "signed-example.json", append(b, '\n'))

	// Verify from the file alone.
	var ex signedExample
	if err := json.Unmarshal(raw, &ex); err != nil {
		t.Fatal(err)
	}
	pol := ex.Policy
	iss, err := VerifyIssuer(ex.RootTrust, pol, &ex.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(ex.Now, 0)
	if !iss.Current(now) || iss.Enforce || iss.Serial != 1 {
		t.Fatalf("issuer %+v", iss)
	}
	var d IssuerDelivery
	if err := cbor.Unmarshal(unhex(t, []byte(ex.IssuerCBOR)), &d); err != nil || !reflect.DeepEqual(d, ex.Issuer) {
		t.Fatalf("delivery cbor: %v", err)
	}
	// The issuer certificate needs the root-class floor: under the default
	// policy (SLH-DSA required) this root cannot sign it.
	if _, err := VerifyIssuer(ex.RootTrust, nil, &ex.Issuer); err == nil {
		t.Fatal("issuer verified without a hash-family signature under the default policy")
	}
	body := unhex(t, []byte(ex.Body))
	env, err := DecodeHeader(ex.PushHeader)
	if err != nil || hex.EncodeToString(env) != ex.PushEnvelope {
		t.Fatalf("header: %v", err)
	}
	var nonces NonceSet
	st, err := Open(env, iss, pol, ex.PushSubject, ex.DeviceID, body, nil, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := nonces.Add(st, now); err != nil {
		t.Fatal(err)
	}
	ed, err := ParseEnveloped(unhex(t, []byte(ex.OnboardReply)))
	if err != nil {
		t.Fatal(err)
	}
	st, err = Open(ed.Envelope, iss, pol, SubjectOnboard, ex.DeviceID, ed.Body, unhex(t, []byte(ex.Request)), now, true)
	if err != nil || !bytes.Equal(ed.Body, body) {
		t.Fatal(err)
	}
	if err := nonces.Add(st, now); err != nil {
		t.Fatal(err)
	}
}
