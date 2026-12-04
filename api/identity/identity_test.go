package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json from the fixed inputs")

const vectorsPath = "testdata/vectors.json"

// Fixed inputs. Test keys only, from fixed seeds; never used anywhere else.
const (
	testHostID = "00000000-0000-4000-8000-000000000001"
	testNonce  = "6e6f6e63652d746573742d766563746f72"
	testTS     = "1796342400"
)

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// testKey is a hybrid private key for tests.
type testKey struct {
	ed  ed25519.PrivateKey
	pq  *mldsa.PrivateKey
	alg string
}

func newTestKey(t testing.TB, edSeed, pqSeed byte, alg string) testKey {
	t.Helper()
	p := mldsa.MLDSA87()
	if alg == sigverify.AlgMLDSA65 {
		p = mldsa.MLDSA65()
	}
	pq, err := mldsa.NewPrivateKey(p, seq(pqSeed, 32))
	if err != nil {
		t.Fatal(err)
	}
	return testKey{ed: ed25519.NewKeyFromSeed(seq(edSeed, 32)), pq: pq, alg: alg}
}

func (k testKey) pub() PublicKey {
	return PublicKey{Ed25519: []byte(k.ed.Public().(ed25519.PublicKey)), PQ: sigverify.Key{Alg: k.alg, Key: k.pq.PublicKey().Bytes()}}
}

// sign returns both halves over msg, padded URL-safe base64. ML-DSA signs
// deterministically so the vectors are stable.
func (k testKey) sign(t testing.TB, msg []byte) (string, string) {
	t.Helper()
	sig, err := k.pq.SignDeterministic(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return base64.URLEncoding.EncodeToString(ed25519.Sign(k.ed, msg)), base64.URLEncoding.EncodeToString(sig)
}

type keys struct {
	nkey     ed25519.PrivateKey
	old65    testKey // stored key of a host bound by identity v1
	new87    testKey // the re-key
	other87  testKey // unrelated
	other65  testKey
	hostID   string
	nonce    string
	ts       string
	policy   *sigverify.Policy
	revoke87 *sigverify.Policy
}

func fixture(t testing.TB) keys {
	revoke := sigverify.DefaultPolicy()
	revoke.Sequence = 1
	revoke.Revoked.Algs = []string{sigverify.AlgMLDSA87}
	return keys{
		nkey:     ed25519.NewKeyFromSeed(seq(0x10, 32)),
		old65:    newTestKey(t, 0x20, 0x40, sigverify.AlgMLDSA65),
		new87:    newTestKey(t, 0x60, 0x80, sigverify.AlgMLDSA87),
		other87:  newTestKey(t, 0xa0, 0xc0, sigverify.AlgMLDSA87),
		other65:  newTestKey(t, 0xb0, 0xd0, sigverify.AlgMLDSA65),
		hostID:   testHostID,
		nonce:    testNonce,
		ts:       testTS,
		revoke87: revoke,
	}
}

// signBind builds a fully signed v2 bind of nk for f's host, with
// continuity signatures by prev when not nil.
func signBind(t testing.TB, f keys, nk testKey, prev *testKey) BindRequest {
	t.Helper()
	pub := nk.pub()
	payload := BindPayload{HostID: f.hostID, Nonce: f.nonce, Key: pub, Timestamp: f.ts}.Bytes()
	msg := BindMessageV2(payload)
	edSig, pqSig := nk.sign(t, msg)
	r := BindRequest{
		HostID: f.hostID, Nonce: f.nonce, Timestamp: f.ts,
		Ed25519Pub: base64.URLEncoding.EncodeToString(pub.Ed25519),
		Sig:        base64.URLEncoding.EncodeToString(ed25519.Sign(f.nkey, BindNKeyMessageV2(payload))),
		Ed25519Sig: edSig,
		PQ:         &sigverify.Key{Alg: pub.PQ.Alg, Key: pub.PQ.Key},
		SigPQ:      pqSig,
	}
	if prev != nil {
		ped, ppq := prev.sign(t, msg)
		r.PrevEd25519Sig = ped
		if prev.alg == sigverify.AlgMLDSA65 {
			r.PrevMLDSASig = ppq
		} else {
			r.PrevSigPQ = ppq
		}
	}
	return r
}

// ---- vectors ----

// vectors is testdata/vectors.json. Byte strings are hex.
type vectors struct {
	Made      string     `json:"made"`
	HostID    string     `json:"host_id"`
	Nonce     string     `json:"nonce"`
	Timestamp string     `json:"ts"`
	NKeyPub   string     `json:"nkey_ed25519_pub"` // raw Ed25519 key behind the nkey
	Old       keyVector  `json:"old_mldsa65"`
	New       keyVector  `json:"new_mldsa87"`
	PayloadV2 string     `json:"payload_v2"`
	KeyJSON   string     `json:"public_key_json"` // text
	KeyCBOR   string     `json:"public_key_cbor"`
	Bind      bindVector `json:"bind_rotation_65_to_87"`
	Reply     string     `json:"bind_reply_cbor"`
	Challenge chalVector `json:"challenge_v2"`
}

type keyVector struct {
	Ed25519       string `json:"ed25519"`
	Alg           string `json:"alg"`
	PQ            string `json:"pq"`
	FingerprintV1 string `json:"fingerprint_v1,omitempty"` // first forms: ML-DSA-65 keys only
	KeyIDV1       string `json:"key_id_v1,omitempty"`
	TombstoneV1   string `json:"tombstone_v1,omitempty"`
	FingerprintV2 string `json:"fingerprint_v2"`
	KeyIDV2       string `json:"key_id_v2"`
	Tombstone     string `json:"tombstone"`
}

type bindVector struct {
	NKeyMessage string `json:"nkey_message"`
	Message     string `json:"message"`
	CBOR        string `json:"request_cbor"`
}

type chalVector struct {
	Payload string `json:"payload"`
	Message string `json:"message"`
	SigPQ   string `json:"sig_pq"` // padded URL-safe base64, as on the wire
}

func keyVec(k PublicKey) keyVector {
	h := hex.EncodeToString
	v2 := FingerprintV2(k)
	v := keyVector{
		Ed25519: h(k.Ed25519), Alg: k.PQ.Alg, PQ: h(k.PQ.Key),
		FingerprintV2: h(v2[:]), KeyIDV2: KeyIDV2(k), Tombstone: Tombstone(k),
	}
	if k.PQ.Alg == sigverify.AlgMLDSA65 {
		v1 := FingerprintV1(k.Ed25519, k.PQ.Key)
		v.FingerprintV1, v.KeyIDV1 = h(v1[:]), KeyIDV1(k.Ed25519, k.PQ.Key)
		v.TombstoneV1 = TombstoneV1(base64.URLEncoding.EncodeToString(k.Ed25519), base64.URLEncoding.EncodeToString(k.PQ.Key))
	}
	return v
}

// chalPayload is an onboard challenge payload as the nkey signs it.
const chalPayload = testHostID + ":UTESTNKEYPUBLIC:" + testNonce + ":" + testTS

func computeVectors(t *testing.T) vectors {
	f := fixture(t)
	h := hex.EncodeToString
	nk := f.new87.pub()
	payload := BindPayload{HostID: f.hostID, Nonce: f.nonce, Key: nk, Timestamp: f.ts}.Bytes()
	kj, err := json.Marshal(nk)
	if err != nil {
		t.Fatal(err)
	}
	kc, err := cbor.Marshal(nk)
	if err != nil {
		t.Fatal(err)
	}
	bind := signBind(t, f, f.new87, &f.old65)
	bc, err := cbor.Marshal(&bind)
	if err != nil {
		t.Fatal(err)
	}
	fp := FingerprintV2(nk)
	rc, err := cbor.Marshal(BindReply{IdentityVersion: Version, ReplyFields: ReplyFields{IdentityFP: fp[:]}})
	if err != nil {
		t.Fatal(err)
	}
	_, chSig := f.new87.sign(t, ChallengeMessageV2([]byte(chalPayload)))
	return vectors{
		Made:      "go test ./api/identity -run TestVectors -update; checked by a second computation in TestVectorsSecondComputation",
		HostID:    f.hostID,
		Nonce:     f.nonce,
		Timestamp: f.ts,
		NKeyPub:   h(f.nkey.Public().(ed25519.PublicKey)),
		Old:       keyVec(f.old65.pub()),
		New:       keyVec(nk),
		PayloadV2: h(payload),
		KeyJSON:   string(kj),
		KeyCBOR:   h(kc),
		Bind:      bindVector{NKeyMessage: h(BindNKeyMessageV2(payload)), Message: h(BindMessageV2(payload)), CBOR: h(bc)},
		Reply:     h(rc),
		Challenge: chalVector{Payload: h([]byte(chalPayload)), Message: h(ChallengeMessageV2([]byte(chalPayload))), SigPQ: chSig},
	}
}

// TestVectors recomputes testdata/vectors.json with this package.
func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(computeVectors(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(vectorsPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s drift; run go test ./api/identity -run TestVectors -update", vectorsPath)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sha(parts ...[]byte) []byte {
	h := sha256.Sum256(bytes.Join(parts, nil))
	return h[:]
}

// dupKey is {"k": key} with key's map(2) turned into a map(3) that repeats
// "ed25519" with the same value.
func dupKey(key, ed []byte) []byte {
	b := append([]byte{0xa1, 0x61, 'k', 0xa3}, key[1:]...)
	b = append(append(b, 0x67), "ed25519"...)
	return append(append(b, 0x58, 0x20), ed...)
}

// TestVectorsSecondComputation checks the file with code written out here,
// not with the package's functions: the fingerprint and payload grammar by
// concatenation, every signature with crypto/ed25519 and crypto/mldsa
// directly, and the CBOR by a generic decode.
func TestVectorsSecondComputation(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, kv := range []keyVector{v.Old, v.New} {
		ed, pq := unhex(t, kv.Ed25519), unhex(t, kv.PQ)
		fp1 := sha(ed, pq)
		fp2 := sha([]byte("admrl-identity/v2"), []byte{0}, ed, []byte(kv.Alg), []byte{0}, pq)
		tomb := sha([]byte(base64.URLEncoding.EncodeToString(ed) + ":" + base64.URLEncoding.EncodeToString(pq)))
		if kv.FingerprintV2 != hex.EncodeToString(fp2) || kv.KeyIDV2 != hex.EncodeToString(fp2[:8]) {
			t.Errorf("%s: v2 forms", kv.Alg)
		}
		if kv.Alg != "ML-DSA-65" {
			if kv.FingerprintV1 != "" || kv.Tombstone != kv.FingerprintV2 {
				t.Errorf("%s: tombstone or v1 forms", kv.Alg)
			}
			continue
		}
		if kv.FingerprintV1 != hex.EncodeToString(fp1) || kv.KeyIDV1 != hex.EncodeToString(fp1[:8]) {
			t.Errorf("%s: v1 forms", kv.Alg)
		}
		if kv.TombstoneV1 != hex.EncodeToString(tomb) || kv.Tombstone != kv.TombstoneV1 {
			t.Errorf("%s: tombstone v1", kv.Alg)
		}
	}
	if v.Old.Alg != "ML-DSA-65" || len(unhex(t, v.Old.PQ)) != 1952 || v.New.Alg != "ML-DSA-87" || len(unhex(t, v.New.PQ)) != 2592 {
		t.Fatal("key sizes")
	}

	newEd, newPQ := unhex(t, v.New.Ed25519), unhex(t, v.New.PQ)
	payload := v.HostID + ":" + v.Nonce + ":" + base64.URLEncoding.EncodeToString(newEd) + ":ML-DSA-87:" +
		base64.URLEncoding.EncodeToString(newPQ) + ":" + v.Timestamp
	if v.PayloadV2 != hex.EncodeToString([]byte(payload)) {
		t.Fatal("payload v2")
	}
	msg := []byte("admiral-identity-bind-v2" + payload)
	nkMsg := []byte("admiral-identity-bind-nkey-v2" + payload)
	if v.Bind.Message != hex.EncodeToString(msg) || v.Bind.NKeyMessage != hex.EncodeToString(nkMsg) {
		t.Fatal("bind messages")
	}

	// The request: exactly these text keys, every signature valid.
	var req map[string]any
	if err := cbor.Unmarshal(unhex(t, v.Bind.CBOR), &req); err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range req {
		names = append(names, k)
	}
	wantNames := []string{"ed25519_pub", "ed25519_sig", "host_id", "nonce", "pq", "prev_ed25519_sig", "prev_mldsa_sig", "sig", "sig_pq", "ts"}
	if !sameSet(names, wantNames) {
		t.Fatalf("request keys %v", names)
	}
	pq := req["pq"].(map[any]any)
	if len(pq) != 2 || pq["alg"] != "ML-DSA-87" || !bytes.Equal(pq["key"].([]byte), newPQ) {
		t.Fatalf("pq %v", pq["alg"])
	}
	if req["host_id"] != v.HostID || req["nonce"] != v.Nonce || req["ts"] != v.Timestamp ||
		req["ed25519_pub"] != base64.URLEncoding.EncodeToString(newEd) {
		t.Fatal("request fields")
	}
	sig := func(k string) []byte {
		b, err := base64.URLEncoding.DecodeString(req[k].(string))
		if err != nil {
			t.Fatal(k, err)
		}
		return b
	}
	pk87, err := mldsa.NewPublicKey(mldsa.MLDSA87(), newPQ)
	if err != nil {
		t.Fatal(err)
	}
	pk65, err := mldsa.NewPublicKey(mldsa.MLDSA65(), unhex(t, v.Old.PQ))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(unhex(t, v.NKeyPub), nkMsg, sig("sig")) {
		t.Error("nkey signature")
	}
	if !ed25519.Verify(newEd, msg, sig("ed25519_sig")) || mldsa.Verify(pk87, msg, sig("sig_pq"), nil) != nil {
		t.Error("new key signatures")
	}
	if !ed25519.Verify(unhex(t, v.Old.Ed25519), msg, sig("prev_ed25519_sig")) || mldsa.Verify(pk65, msg, sig("prev_mldsa_sig"), nil) != nil {
		t.Error("previous key signatures")
	}

	// Key forms.
	wantJSON := `{"ed25519":"` + base64.RawURLEncoding.EncodeToString(newEd) + `","pq":{"alg":"ML-DSA-87","key":"` + base64.RawURLEncoding.EncodeToString(newPQ) + `"}}`
	if v.KeyJSON != wantJSON {
		t.Error("public key JSON")
	}
	var kc map[string]any
	if err := cbor.Unmarshal(unhex(t, v.KeyCBOR), &kc); err != nil || len(kc) != 2 || !bytes.Equal(kc["ed25519"].([]byte), newEd) {
		t.Fatalf("public key CBOR: %v", err)
	}
	if !strings.HasPrefix(v.KeyCBOR, "a267656432353531395820") { // map(2) "ed25519" bytes(32)
		t.Errorf("public key CBOR prefix %s", v.KeyCBOR[:22])
	}

	// Reply: identity_version 2 and identity_fp = fingerprint v2 of the new key.
	var rep map[string]any
	if err := cbor.Unmarshal(unhex(t, v.Reply), &rep); err != nil || len(rep) != 2 || rep["identity_version"] != uint64(2) ||
		hex.EncodeToString(rep["identity_fp"].([]byte)) != v.New.FingerprintV2 {
		t.Fatalf("reply %v %v", err, rep)
	}

	// Challenge.
	cmsg := append([]byte("admiral-identity-challenge-v2"), unhex(t, v.Challenge.Payload)...)
	csig, err := base64.URLEncoding.DecodeString(v.Challenge.SigPQ)
	if err != nil || v.Challenge.Message != hex.EncodeToString(cmsg) || mldsa.Verify(pk87, cmsg, csig, nil) != nil {
		t.Fatal("challenge")
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, s := range a {
		m[s] = true
	}
	for _, s := range b {
		if !m[s] {
			return false
		}
	}
	return true
}

// ---- payload ----

func TestParseBindPayloadV2(t *testing.T) {
	f := fixture(t)
	p := BindPayload{HostID: f.hostID, Nonce: f.nonce, Key: f.new87.pub(), Timestamp: f.ts}
	got, err := ParseBindPayloadV2(p.Bytes())
	if err != nil || got.HostID != p.HostID || got.Nonce != p.Nonce || got.Timestamp != p.Timestamp || !got.Key.Equal(p.Key) {
		t.Fatalf("round trip: %v", err)
	}
	ed := base64.URLEncoding.EncodeToString(p.Key.Ed25519)
	pq := base64.URLEncoding.EncodeToString(p.Key.PQ.Key)
	bad := map[string]string{
		"seven fields":   string(p.Bytes()) + ":x",
		"empty nonce":    f.hostID + "::" + ed + ":ML-DSA-87:" + pq + ":" + f.ts,
		"unknown alg":    f.hostID + ":" + f.nonce + ":" + ed + ":ML-DSA-99:" + pq + ":" + f.ts,
		"ed25519 as pq":  f.hostID + ":" + f.nonce + ":" + ed + ":Ed25519:" + ed + ":" + f.ts,
		"wrong size":     f.hostID + ":" + f.nonce + ":" + ed + ":ML-DSA-65:" + pq + ":" + f.ts,
		"unpadded":       f.hostID + ":" + f.nonce + ":" + strings.TrimRight(ed, "=") + ":ML-DSA-87:" + pq + ":" + f.ts,
		"std base64":     f.hostID + ":" + f.nonce + ":" + ed + ":ML-DSA-87:" + base64.StdEncoding.EncodeToString(p.Key.PQ.Key) + ":" + f.ts,
		"ts not decimal": f.hostID + ":" + f.nonce + ":" + ed + ":ML-DSA-87:" + pq + ":-1",
		"too large":      string(p.Bytes()) + strings.Repeat("0", MaxBindPayload),
	}
	if !strings.ContainsAny(base64.StdEncoding.EncodeToString(p.Key.PQ.Key), "+/") {
		t.Fatal("fixture key has no +/ to tell std from url base64")
	}
	for name, s := range bad {
		if _, err := ParseBindPayloadV2([]byte(s)); !errors.Is(err, ErrPayload) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A v1 payload never parses as v2, and a v1 bind replayed as v2 fails.
func TestV1PayloadIsNotV2(t *testing.T) {
	f := fixture(t)
	old := f.old65.pub()
	v1 := []byte(f.hostID + ":" + f.nonce + ":" + base64.URLEncoding.EncodeToString(old.Ed25519) + ":" +
		base64.URLEncoding.EncodeToString(old.PQ.Key) + ":" + f.ts)
	if _, err := ParseBindPayloadV2(v1); !errors.Is(err, ErrPayload) {
		t.Fatalf("v1 payload parsed as v2: %v", err)
	}
	// The v1 signatures of a key, sent in a v2 bind of the same key.
	v1msg := append([]byte("admiral-identity-bind-v1"), v1...)
	edSig, pqSig := f.new87.sign(t, v1msg)
	r := signBind(t, f, f.new87, nil)
	r.Ed25519Sig, r.SigPQ = edSig, pqSig
	if err := r.VerifyV2(f.hostID, f.new87.pub(), nil); !errors.Is(err, ErrEd25519Sig) {
		t.Fatalf("v1-domain signatures accepted as v2: %v", err)
	}
	// And a v1 request is not a v2 one.
	v1req := BindRequest{HostID: f.hostID, Nonce: f.nonce, Timestamp: f.ts, Ed25519Pub: "x", MLDSA65Pub: "y", Sig: "s", Ed25519Sig: "e", MLDSASig: "m"}
	if v1req.IsV2() || v1req.CheckShapeV2() == nil {
		t.Fatal("v1 request taken as v2")
	}
}

// ---- bind checks ----

func checkBind(t *testing.T, r BindRequest, hostID string, prev *PublicKey, pol *sigverify.Policy) error {
	t.Helper()
	if err := r.CheckShapeV2(); err != nil {
		return err
	}
	k, err := r.KeyV2(pol)
	if err != nil {
		return err
	}
	return r.VerifyV2(hostID, k, prev)
}

func TestBindV2(t *testing.T) {
	f := fixture(t)
	old, nk, other := f.old65.pub(), f.new87.pub(), f.other87.pub()
	cases := []struct {
		name string
		req  func() BindRequest
		prev *PublicKey
		want error
	}{
		{"first bind", func() BindRequest { return signBind(t, f, f.new87, nil) }, nil, nil},
		{"rotation 65 to 87", func() BindRequest { return signBind(t, f, f.new87, &f.old65) }, &old, nil},
		{"rotation 87 to 87", func() BindRequest { return signBind(t, f, f.new87, &f.other87) }, &other, nil},
		{"idempotent repeat", func() BindRequest { return signBind(t, f, f.new87, &f.new87) }, &nk, nil},
		{"rotation without continuity", func() BindRequest { return signBind(t, f, f.new87, nil) }, &old, ErrContinuity},
		{"no prev Ed25519", func() BindRequest { r := signBind(t, f, f.new87, &f.old65); r.PrevEd25519Sig = ""; return r }, &old, ErrContinuity},
		{"no prev ML-DSA-65", func() BindRequest { r := signBind(t, f, f.new87, &f.old65); r.PrevMLDSASig = ""; return r }, &old, ErrContinuity},
		{"65 prev sent as prev_sig_pq", func() BindRequest {
			r := signBind(t, f, f.new87, &f.old65)
			r.PrevSigPQ, r.PrevMLDSASig = r.PrevMLDSASig, ""
			return r
		}, &old, ErrContinuity},
		{"no prev_sig_pq", func() BindRequest { r := signBind(t, f, f.new87, &f.other87); r.PrevSigPQ = ""; return r }, &other, ErrContinuity},
		{"prev signed by another key", func() BindRequest { return signBind(t, f, f.new87, &f.other65) }, &old, ErrContinuity},
		{"prev halves from two keys", func() BindRequest {
			r := signBind(t, f, f.new87, &f.old65)
			r.PrevEd25519Sig = signBind(t, f, f.new87, &f.other65).PrevEd25519Sig
			return r
		}, &old, ErrContinuity},
		{"bad Ed25519 before bad pq", func() BindRequest {
			r := signBind(t, f, f.new87, nil)
			o := signBind(t, f, f.other87, nil)
			r.Ed25519Sig, r.SigPQ = o.Ed25519Sig, o.SigPQ
			return r
		}, nil, ErrEd25519Sig},
		{"bad pq", func() BindRequest {
			r := signBind(t, f, f.new87, nil)
			r.SigPQ = signBind(t, f, f.other87, nil).SigPQ
			return r
		}, nil, ErrPQSig},
		{"pq key swapped", func() BindRequest { r := signBind(t, f, f.new87, nil); r.PQ = &other.PQ; return r }, nil, ErrEd25519Sig},
		{"65 key as new key", func() BindRequest { return signBind(t, f, f.old65, nil) }, nil, ErrKey},
		{"missing sig_pq", func() BindRequest { r := signBind(t, f, f.new87, nil); r.SigPQ = ""; return r }, nil, ErrShape},
		{"v1 field present", func() BindRequest { r := signBind(t, f, f.new87, nil); r.MLDSA65Pub = "x"; return r }, nil, ErrShape},
		{"colon in nonce", func() BindRequest { r := signBind(t, f, f.new87, nil); r.Nonce = "a:b"; return r }, nil, ErrShape},
		{"unpadded ed25519_pub", func() BindRequest {
			r := signBind(t, f, f.new87, nil)
			r.Ed25519Pub = strings.TrimRight(r.Ed25519Pub, "=")
			return r
		}, nil, ErrKey},
		{"wrong pq size", func() BindRequest { r := signBind(t, f, f.new87, nil); r.PQ.Key = r.PQ.Key[1:]; return r }, nil, ErrKey},
	}
	for _, c := range cases {
		if err := checkBind(t, c.req(), f.hostID, c.prev, nil); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
	// Signed for another host.
	r := signBind(t, f, f.new87, nil)
	if err := r.VerifyV2("00000000-0000-4000-8000-000000000002", nk, nil); !errors.Is(err, ErrEd25519Sig) {
		t.Errorf("other host: %v", err)
	}
}

func TestPolicy(t *testing.T) {
	f := fixture(t)
	r := signBind(t, f, f.new87, nil)
	if _, err := r.KeyV2(f.revoke87); !errors.Is(err, ErrKey) {
		t.Fatalf("revoked alg accepted: %v", err)
	}
	if _, err := r.KeyV2(sigverify.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	if got := Algs(nil); !reflect.DeepEqual(got, []string{"ML-DSA-87"}) {
		t.Fatalf("Algs(default) = %v", got)
	}
	if got := Algs(f.revoke87); got != nil {
		t.Fatalf("Algs(revoked) = %v", got)
	}
	// A policy needing the hash family too refuses a lattice-only key.
	hash := sigverify.DefaultPolicy()
	hash.Sequence = 1
	hash.Require[sigverify.PurposeIdentity] = []string{sigverify.FamilyEC, sigverify.FamilyLattice, sigverify.FamilyHash}
	if _, err := r.KeyV2(hash); !errors.Is(err, ErrKey) || Algs(hash) != nil {
		t.Fatalf("hash policy: %v %v", err, Algs(hash))
	}
}

func TestChallengeV2(t *testing.T) {
	f := fixture(t)
	p := []byte(chalPayload)
	_, sig := f.new87.sign(t, ChallengeMessageV2(p))
	if err := VerifyChallengeV2(f.new87.pub(), p, sig); err != nil {
		t.Fatal(err)
	}
	_, v1sig := f.new87.sign(t, append([]byte("admiral-identity-challenge-v1"), p...))
	_, otherSig := f.other87.sign(t, ChallengeMessageV2(p))
	for name, s := range map[string]string{"v1 domain": v1sig, "other key": otherSig, "empty": "", "garbage": "!!"} {
		if err := VerifyChallengeV2(f.new87.pub(), p, s); !errors.Is(err, ErrPQSig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---- forms ----

func TestPublicKeyForms(t *testing.T) {
	f := fixture(t)
	k := f.new87.pub()
	j, _ := json.Marshal(k)
	var kj PublicKey
	if err := json.Unmarshal(j, &kj); err != nil || !kj.Equal(k) {
		t.Fatalf("json: %v", err)
	}
	c, _ := cbor.Marshal(k)
	var kc PublicKey
	if err := cbor.Unmarshal(c, &kc); err != nil || !kc.Equal(k) {
		t.Fatalf("cbor: %v", err)
	}
	// Nested in a lenient outer object, the key is still strict.
	var outer struct {
		K PublicKey `cbor:"k" json:"k"`
	}
	ed := base64.RawURLEncoding.EncodeToString(k.Ed25519)
	pq := base64.RawURLEncoding.EncodeToString(k.PQ.Key)
	badJSON := map[string]string{
		"unknown field": `{"ed25519":"` + ed + `","pq":{"alg":"ML-DSA-87","key":"` + pq + `"},"x":1}`,
		"unknown in pq": `{"ed25519":"` + ed + `","pq":{"alg":"ML-DSA-87","key":"` + pq + `","kid":"a"}}`,
		"unknown alg":   `{"ed25519":"` + ed + `","pq":{"alg":"ML-DSA-99","key":"` + pq + `"}}`,
		"wrong size":    `{"ed25519":"` + ed + `","pq":{"alg":"ML-DSA-65","key":"` + pq + `"}}`,
		"padded":        `{"ed25519":"` + base64.URLEncoding.EncodeToString(k.Ed25519) + `","pq":{"alg":"ML-DSA-87","key":"` + pq + `"}}`,
		"no ed25519":    `{"pq":{"alg":"ML-DSA-87","key":"` + pq + `"}}`,
		"Ed25519 as pq": `{"ed25519":"` + ed + `","pq":{"alg":"Ed25519","key":"` + ed + `"}}`,
	}
	for name, s := range badJSON {
		if err := json.Unmarshal([]byte(`{"k":`+s+`}`), &outer); err == nil {
			t.Errorf("json %s accepted", name)
		}
	}
	if err := kj.UnmarshalJSON(append(j, []byte(" {}")...)); err == nil {
		t.Error("json trailing data accepted")
	}
	type extra struct {
		Ed25519 []byte        `cbor:"ed25519"`
		PQ      sigverify.Key `cbor:"pq"`
		X       int           `cbor:"x"`
	}
	type alt struct {
		Ed25519 []byte        `cbor:"ed25519"`
		PQ      sigverify.Key `cbor:"pq"`
	}
	enc := func(v any) []byte { b, _ := cbor.Marshal(map[string]any{"k": v}); return b }
	badCBOR := map[string][]byte{
		"unknown field": enc(extra{k.Ed25519, k.PQ, 1}),
		"short ed25519": enc(alt{k.Ed25519[1:], k.PQ}),
		"unknown alg":   enc(alt{k.Ed25519, sigverify.Key{Alg: "X", Key: k.PQ.Key}}),
		"too large":     enc(alt{k.Ed25519, sigverify.Key{Alg: "ML-DSA-87", Key: make([]byte, MaxPublicKeyEncoded)}}),
		"duplicate key": dupKey(c, k.Ed25519),
	}
	for name, b := range badCBOR {
		if err := cbor.Unmarshal(b, &outer); err == nil {
			t.Errorf("cbor %s accepted", name)
		}
	}
}

// A v1 bind encodes byte for byte as the agent's request struct does today.
func TestBindRequestV1Bytes(t *testing.T) {
	agent := struct {
		HostID       string `cbor:"host_id"`
		Nonce        string `cbor:"nonce"`
		Timestamp    string `cbor:"ts"`
		Ed25519Pub   string `cbor:"ed25519_pub"`
		MLDSA65Pub   string `cbor:"mldsa65_pub"`
		Sig          string `cbor:"sig"`
		Ed25519Sig   string `cbor:"ed25519_sig"`
		MLDSASig     string `cbor:"mldsa_sig"`
		PrevMLDSASig string `cbor:"prev_mldsa_sig,omitempty"`
	}{testHostID, testNonce, testTS, "ZWQ=", "bWw=", "c2ln", "ZWRzaWc=", "bWxzaWc=", "cHJldg=="}
	r := BindRequest{HostID: testHostID, Nonce: testNonce, Timestamp: testTS, Ed25519Pub: "ZWQ=", MLDSA65Pub: "bWw=",
		Sig: "c2ln", Ed25519Sig: "ZWRzaWc=", MLDSASig: "bWxzaWc=", PrevMLDSASig: "cHJldg=="}
	a, _ := cbor.Marshal(agent)
	b, _ := cbor.Marshal(&r)
	if !bytes.Equal(a, b) {
		t.Fatalf("v1 bind bytes changed:\n%x\n%x", a, b)
	}
	var back BindRequest
	if err := cbor.Unmarshal(a, &back); err != nil || back != r {
		t.Fatalf("decode: %v", err)
	}
}

// The bind reply without identity_fp is today's {identity_version: 2}, and
// ReplyFields flattens when embedded.
func TestBindReplyBytes(t *testing.T) {
	today, _ := cbor.Marshal(struct {
		IdentityVersion int `cbor:"identity_version"`
	}{2})
	now, _ := cbor.Marshal(BindReply{IdentityVersion: Version})
	if !bytes.Equal(today, now) {
		t.Fatalf("reply bytes changed: %x vs %x", now, today)
	}
	b, _ := cbor.Marshal(struct {
		JWT string `cbor:"jwt"`
		ReplyFields
	}{"j", ReplyFields{IdentityFP: []byte{1}, IdentityAlgs: []string{"ML-DSA-87"}}})
	var m map[string]any
	if err := cbor.Unmarshal(b, &m); err != nil || len(m) != 3 || m[KeyIdentityFP] == nil || m[KeyIdentityAlgs] == nil {
		t.Fatalf("embedded fields: %v %v", err, m)
	}
}

func TestDerivedForms(t *testing.T) {
	f := fixture(t)
	old := f.old65.pub()
	if Tombstone(old) != TombstoneV1(base64.URLEncoding.EncodeToString(old.Ed25519), base64.URLEncoding.EncodeToString(old.PQ.Key)) {
		t.Fatal("65 tombstone must keep its first form")
	}
	if TombstoneV1("", "x") != "" || TombstoneV1("x", "") != "" {
		t.Fatal("tombstone of a missing key")
	}
	if FingerprintV2(old) == FingerprintV2(f.new87.pub()) || FromV1(old.Ed25519, old.PQ.Key).Equal(f.new87.pub()) || !FromV1(old.Ed25519, old.PQ.Key).Equal(old) {
		t.Fatal("forms")
	}
	// The alg is inside the v2 fingerprint: same bytes, other alg name, other value.
	k := f.new87.pub()
	k2 := k
	k2.PQ.Alg = "ML-DSA-87x"
	if FingerprintV2(k) == FingerprintV2(k2) {
		t.Fatal("alg not bound")
	}
}
