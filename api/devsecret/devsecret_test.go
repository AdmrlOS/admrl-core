package devsecret

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json from the fixed inputs")

const vectorsPath = "testdata/vectors.json"

// vectors is testdata/vectors.json. Byte strings are hex.
type vectors struct {
	Made     string         `json:"made"`
	Secret   string         `json:"secret"`
	DeviceID string         `json:"device_id"`
	Derive   []deriveVector `json:"derive"`
	MAC      macVector      `json:"mac"`
	Gateway  gatewayVector  `json:"gateway"`
	BLE      bleVector      `json:"ble"`
	Issued   issuedVector   `json:"issued"`
}

type deriveVector struct {
	Label    string `json:"label"`
	DeviceID string `json:"device_id"`
	Info     string `json:"info"`
	Key      string `json:"key"`
}

// macVector: key = Derive([Size]byte(secret), label, device_id).
type macVector struct {
	Label string `json:"label"`
	Msg   string `json:"msg"`
	MAC   string `json:"mac"`
}

type gatewayVector struct {
	Handle   string `json:"handle"`
	PSK      string `json:"psk"`
	Prologue string `json:"prologue"`
}

type bleVector struct {
	CPK          string `json:"cpk"`
	Nonce        string `json:"nonce"`
	SessionKey   string `json:"session_key"`
	X25519Shared string `json:"x25519_shared"`
	V3Key        string `json:"v3_key"`
}

// issuedVector: CBOR of Issued{secret, epoch, handle}.
type issuedVector struct {
	Epoch  uint64 `json:"epoch"`
	Handle string `json:"handle"`
	CBOR   string `json:"cbor"`
}

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

var allLabels = []Label{LabelGatewayPSK, LabelIdentityHMAC, LabelBLESession, LabelAttest, LabelEnvelopeHMAC}

// computeVectors fills every output from the fixed inputs with this package.
func computeVectors(t *testing.T) vectors {
	secret := seq(0x00, Size)
	id, otherID := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	v := vectors{
		Made:     "go test ./api/devsecret -run TestVectors -update; outputs also checked by a hand-written HKDF in devsecret_test.go",
		Secret:   hex.EncodeToString(secret),
		DeviceID: id,
	}
	add := func(l Label, dev string) {
		k := Derive([Size]byte(secret), l, dev)
		v.Derive = append(v.Derive, deriveVector{string(l), dev, hex.EncodeToString([]byte("admrl/" + string(l) + "/v1\x00" + dev)), hex.EncodeToString(k[:])})
	}
	for _, l := range allLabels {
		add(l, id)
	}
	add(LabelGatewayPSK, otherID)

	msg := []byte("admrl device secret identity proof vector")
	mac := MAC(Derive([Size]byte(secret), LabelIdentityHMAC, id), msg)
	v.MAC = macVector{string(LabelIdentityHMAC), hex.EncodeToString(msg), hex.EncodeToString(mac[:])}

	handle := [HandleSize]byte(seq(0xa0, HandleSize))
	psk := GatewayPSK([Size]byte(secret), id)
	v.Gateway = gatewayVector{hex.EncodeToString(handle[:]), hex.EncodeToString(psk[:]), hex.EncodeToString(GatewayPrologue(handle))}

	cpk, nonce, shared := seq(0x40, 32), seq(0x60, 16), seq(0x80, 32)
	sk := BLESessionKey([Size]byte(secret), id, cpk, nonce)
	v3 := BLEv3Key(shared, sk)
	v.BLE = bleVector{hex.EncodeToString(cpk), hex.EncodeToString(nonce), hex.EncodeToString(sk[:]), hex.EncodeToString(shared), hex.EncodeToString(v3[:])}

	iss := Issued{Secret: secret, Epoch: 1, Handle: handle[:]}
	b, err := cbor.Marshal(&iss)
	if err != nil {
		t.Fatal(err)
	}
	v.Issued = issuedVector{1, hex.EncodeToString(handle[:]), hex.EncodeToString(b)}
	return v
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
		t.Fatalf("%s drift; run go test ./api/devsecret -run TestVectors -update\n%s", vectorsPath, got)
	}
}

// handHKDF is RFC 5869 HKDF-SHA256 for 32 bytes out, written with HMAC only:
// PRK = HMAC(salt = 32 zero bytes, ikm); OKM = HMAC(PRK, info || 0x01).
func handHKDF(ikm []byte, info []byte) []byte {
	ext := hmac.New(sha256.New, make([]byte, sha256.Size))
	ext.Write(ikm)
	exp := hmac.New(sha256.New, ext.Sum(nil))
	exp.Write(info)
	exp.Write([]byte{1})
	return exp.Sum(nil)
}

func handMAC(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// TestVectorsIndependent checks the file's outputs from its inputs without
// this package, so the vectors are not self-fulfilling.
func TestVectorsIndependent(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	eq := func(name string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Errorf("%s: got %x want %s", name, got, want)
		}
	}
	secret := h(v.Secret)
	if len(secret) != 32 || len(v.Derive) != 6 {
		t.Fatalf("inputs: secret %d bytes, %d derive vectors", len(secret), len(v.Derive))
	}
	key := func(label, id string) []byte {
		return handHKDF(secret, []byte("admrl/"+label+"/v1\x00"+id))
	}
	for _, d := range v.Derive {
		eq("info "+d.Label, []byte("admrl/"+d.Label+"/v1\x00"+d.DeviceID), d.Info)
		eq("derive "+d.Label+" "+d.DeviceID, handHKDF(secret, h(d.Info)), d.Key)
	}
	eq("mac", handMAC(key(v.MAC.Label, v.DeviceID), h(v.MAC.Msg)), v.MAC.MAC)
	eq("gateway psk", key("mcu-gw-psk", v.DeviceID), v.Gateway.PSK)
	eq("gateway prologue", append([]byte("admrl-mcu-gw/2"), h(v.Gateway.Handle)...), v.Gateway.Prologue)
	sk := handMAC(key("ble-session", v.DeviceID), append(h(v.BLE.CPK), h(v.BLE.Nonce)...))
	eq("ble session_key", sk, v.BLE.SessionKey)
	eq("ble v3", handHKDF(append(h(v.BLE.X25519Shared), sk...), []byte("admrl-ble-session/v3")), v.BLE.V3Key)
	// CBOR map(3) {1: bstr(32) secret, 2: epoch, 3: bstr(16) handle}, by hand.
	want := append(append([]byte{0xa3, 0x01, 0x58, 0x20}, secret...), 0x02, byte(v.Issued.Epoch), 0x03, 0x50)
	eq("issued cbor", append(want, h(v.Issued.Handle)...), v.Issued.CBOR)

	var iss Issued
	if err := cbor.Unmarshal(h(v.Issued.CBOR), &iss); err != nil || iss.Validate() != nil || !bytes.Equal(iss.Secret, secret) {
		t.Fatalf("issued decode: %v %v", err, iss.Validate())
	}
}

// Different label or device id gives a different key; every label is distinct.
func TestSeparation(t *testing.T) {
	secret := seq(0x00, Size)
	seen := map[[Size]byte]string{}
	for _, l := range allLabels {
		for _, id := range []string{"a", "b", "a\x00", ""} {
			k := Derive([Size]byte(secret), l, id)
			name := fmt.Sprintf("%s/%q", l, id)
			if prev, dup := seen[k]; dup {
				t.Fatalf("%s and %s derive the same key", prev, name)
			}
			seen[k] = name
		}
	}
	other := seq(0x01, Size)
	if Derive([Size]byte(secret), LabelGatewayPSK, "a") == Derive([Size]byte(other), LabelGatewayPSK, "a") {
		t.Fatal("different secrets derive the same key")
	}
	if GatewayPSK([Size]byte(secret), "a") != Derive([Size]byte(secret), LabelGatewayPSK, "a") {
		t.Fatal("GatewayPSK is not Derive with mcu-gw-psk")
	}
}

func TestSecretSize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := Secret(make([]byte, n)); err == nil {
			t.Errorf("Secret accepted %d bytes", n)
		}
	}
	b := seq(0x01, Size)
	s, err := Secret(b)
	if err != nil || !bytes.Equal(s[:], b) {
		t.Fatalf("Secret(32 bytes) = %x, %v", s, err)
	}
}

func TestVerify(t *testing.T) {
	key := Derive([Size]byte(seq(0x00, Size)), LabelIdentityHMAC, "a")
	msg := []byte("payload")
	mac := MAC(key, msg)
	if !Verify(key, msg, mac[:]) {
		t.Fatal("valid mac refused")
	}
	bad := mac
	bad[31] ^= 1
	otherKey := key
	otherKey[0] ^= 1
	for name, ok := range map[string]bool{
		"flipped bit": Verify(key, msg, bad[:]),
		"short":       Verify(key, msg, mac[:31]),
		"long":        Verify(key, msg, append(mac[:], 0)),
		"empty":       Verify(key, msg, nil),
		"other msg":   Verify(key, []byte("payloaD"), mac[:]),
		"other key":   Verify(otherKey, msg, mac[:]),
	} {
		if ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestIssuedValidate(t *testing.T) {
	good := Issued{Secret: seq(0, Size), Epoch: 1, Handle: seq(0, HandleSize)}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Issued){
		"no secret":    func(i *Issued) { i.Secret = nil },
		"short secret": func(i *Issued) { i.Secret = i.Secret[:31] },
		"long secret":  func(i *Issued) { i.Secret = seq(0, Size+1) },
		"no handle":    func(i *Issued) { i.Handle = nil },
		"short handle": func(i *Issued) { i.Handle = i.Handle[:15] },
		"long handle":  func(i *Issued) { i.Handle = seq(0, HandleSize+1) },
		"epoch 0":      func(i *Issued) { i.Epoch = 0 },
	} {
		i := good
		mod(&i)
		if i.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A wrong-typed or missing field decodes to something Validate refuses.
	for _, b := range []string{"a0", "a2015820" + strings.Repeat("00", 32) + "0201", "a3015820" + strings.Repeat("00", 32) + "02000350" + strings.Repeat("00", 16)} {
		var i Issued
		raw, _ := hex.DecodeString(b)
		if err := cbor.Unmarshal(raw, &i); err == nil && i.Validate() == nil {
			t.Errorf("%s accepted", b)
		}
	}
}

func TestIssuedNotPrinted(t *testing.T) {
	secret := bytes.Repeat([]byte{0xab}, Size)
	i := Issued{Secret: secret, Epoch: 2, Handle: seq(0, HandleSize)}
	for _, s := range []string{fmt.Sprint(i), fmt.Sprintf("%v %+v %#v %s", i, &i, i, &i)} {
		if strings.Contains(s, "abab") || strings.Contains(s, "171, 171") || strings.Contains(s, "[171") {
			t.Fatalf("secret printed: %s", s)
		}
	}
}
