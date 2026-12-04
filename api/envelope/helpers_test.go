package envelope

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// keypair is an Ed25519 and ML-DSA-87 key made from fixed seeds (labels), so
// every signature in the tests is deterministic.
type keypair struct {
	kid string
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
}

func newKeypair(tb testing.TB, kid string) *keypair {
	tb.Helper()
	edSeed := sha256.Sum256([]byte("admrl-core envelope test ed25519 " + kid))
	mlSeed := sha256.Sum256([]byte("admrl-core envelope test ml-dsa-87 " + kid))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed[:])
	if err != nil {
		tb.Fatal(err)
	}
	return &keypair{kid: kid, ed: ed25519.NewKeyFromSeed(edSeed[:]), ml: ml}
}

func (k *keypair) keys() []sigverify.Key {
	return []sigverify.Key{
		{Alg: sigverify.AlgEd25519, Key: sigverify.Base64URL(k.ed.Public().(ed25519.PublicKey))},
		{Alg: sigverify.AlgMLDSA87, Key: k.ml.PublicKey().Bytes()},
	}
}

func (k *keypair) sign(tb testing.TB, msg []byte) []sigverify.Sig {
	tb.Helper()
	ml, err := k.ml.SignDeterministic(msg, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return []sigverify.Sig{
		{Alg: sigverify.AlgEd25519, KeyID: k.kid, Sig: ed25519.Sign(k.ed, msg)},
		{Alg: sigverify.AlgMLDSA87, KeyID: k.kid, Sig: ml},
	}
}

// rootEntry is a release trust entry with Ed25519 and ML-DSA-87 only.
func (k *keypair) rootEntry() sigverify.Entry {
	ks := k.keys()
	return sigverify.Entry{KeyID: k.kid, Role: sigverify.RoleBuild, Pub: ks[0].Key, Keys: ks[1:]}
}

// testPolicy revokes SLH-DSA: this repo has no SLH-DSA signer, and root
// class keeps a floor of two families.
func testPolicy() *sigverify.Policy {
	p := sigverify.DefaultPolicy()
	p.Sequence = 1
	p.Revoked.Algs = []string{sigverify.AlgSLHDSASHA2192}
	return p
}

var (
	t0       = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	testBody = []byte("message body")
	testReq  = []byte("request body")
)

func testNonce(b byte) []byte {
	n := make([]byte, NonceSize)
	for i := range n {
		n[i] = b + byte(i)
	}
	return n
}

// pushStatement is the statement of a push sent at t0.
func pushStatement() Statement {
	return Statement{Subject: "cmd.dev-1.desired", DeviceID: "dev-1", IssuedAt: t0.Unix(), Expires: t0.Unix() + PushLifetime,
		Nonce: testNonce(0), Payload: Hash(testBody)}
}

// replyStatement is the statement of a reply to testReq sent at t0.
func replyStatement() Statement {
	return Statement{Subject: "backend.dev-1.desired.pull", DeviceID: "dev-1", IssuedAt: t0.Unix(), Expires: t0.Unix() + ReplyLifetime,
		Nonce: testNonce(0x10), Payload: Hash(testBody), Request: Hash(testReq)}
}

// testIssuer is the issuer certificate of k, valid for 30 days from t0.
func testIssuer(k *keypair) *Issuer {
	return &Issuer{Schema: IssuerSchema, KID: k.kid, Serial: 1, NotBefore: t0, NotAfter: t0.Add(30 * 24 * time.Hour), Keys: k.keys()}
}

func mustJSON(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// seal signs raw statement bytes as the issuer would and returns the
// envelope CBOR. The encoding is not checked, so tests can seal bad
// statements.
func seal(tb testing.TB, k *keypair, statement []byte) []byte {
	tb.Helper()
	b, err := cbor.Marshal(Envelope{Statement: statement, Signatures: k.sign(tb, SignedBytes(statement)), KID: k.kid})
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func sealStatement(tb testing.TB, k *keypair, s Statement) []byte {
	tb.Helper()
	b, err := EncodeStatement(&s)
	if err != nil {
		tb.Fatal(err)
	}
	return seal(tb, k, b)
}
