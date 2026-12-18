package slhdsa

import (
	"bytes"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
)

// opensslKey is the throwaway key in testdata/key.hex (gen-openssl-fixture.sh).
func opensslKey(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/key.hex")
	if err != nil {
		t.Fatal(err)
	}
	return unhex(t, strings.TrimSpace(string(raw)))
}

// derivedKey is a valid key built from a label, for tests that need more than
// one key (no key generation ships in the package).
func derivedKey(label string) []byte {
	var priv [PrivateKeySize]byte
	for i := range 3 {
		sum := sha256.Sum256([]byte{byte(i), label[0]})
		copy(priv[i*n:], sum[:n])
	}
	var auth [hp * n]byte
	root := xmssRoot(priv[:n], priv[2*n:3*n], d-1, 0, 0, auth[:])
	copy(priv[3*n:], root[:])
	return priv[:]
}

func TestSignDeterministicMatchesOpenSSL(t *testing.T) {
	priv := opensslKey(t)
	pub, err := PublicKey(priv)
	if err != nil || !bytes.Equal(pub, priv[2*n:]) || len(pub) != PublicKeySize {
		t.Fatalf("PublicKey: %x, %v", pub, err)
	}
	for _, name := range []string{"empty", "4k"} {
		msg, err := os.ReadFile("testdata/msg-" + name + ".bin")
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile("testdata/sig-" + name + ".bin")
		if err != nil {
			t.Fatal(err)
		}
		got, err := SignDeterministic(priv, msg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: signature differs from OpenSSL (len %d want %d)", name, len(got), len(want))
		}
		if !Verify(pub, msg, got) {
			t.Errorf("%s: Verify refuses the signature", name)
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	priv := derivedKey("a")
	pub, err := PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	other, err := PublicKey(derivedKey("b"))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("admiral custom board statement")
	sig, err := SignDeterministic(priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize || !Verify(pub, msg, sig) {
		t.Fatalf("len %d, verify refused", len(sig))
	}
	if again, _ := SignDeterministic(priv, msg); !bytes.Equal(sig, again) {
		t.Error("signing is not deterministic")
	}
	bad := bytes.Clone(msg)
	bad[3] ^= 1
	if Verify(pub, bad, sig) {
		t.Error("flipped message bit verifies")
	}
	if Verify(other, msg, sig) {
		t.Error("different key verifies")
	}
	if verifyContext(pub, msg, []byte{1}, sig) {
		t.Error("signature verifies under a non-empty context")
	}
	sig2, err := SignDeterministic(priv, bad)
	if err != nil || bytes.Equal(sig, sig2) || !Verify(pub, bad, sig2) {
		t.Errorf("distinct messages: %v", err)
	}
}

func TestSignRefusesBadKeys(t *testing.T) {
	good := derivedKey("a")
	flip := func(off int) []byte {
		k := bytes.Clone(good)
		k[off] ^= 1
		return k
	}
	cases := map[string][]byte{
		"empty":         nil,
		"short":         good[:PrivateKeySize-1],
		"long":          append(bytes.Clone(good), 0),
		"public only":   good[2*n:],
		"root flipped":  flip(3*n + 5),
		"sk.seed wrong": flip(0),
		"pk.seed wrong": flip(2 * n),
	}
	for name, priv := range cases {
		if sig, err := SignDeterministic(priv, []byte("m")); err == nil || sig != nil {
			t.Errorf("%s: signed", name)
		}
		if pub, err := PublicKey(priv); err == nil || pub != nil {
			t.Errorf("%s: PublicKey accepted", name)
		}
	}
	// SK.prf is not covered by the root, so a different one is a different but valid key.
	if _, err := SignDeterministic(flip(n), []byte("m")); err != nil {
		t.Errorf("sk.prf change refused: %v", err)
	}
}

func BenchmarkSign4K(b *testing.B) {
	priv := opensslKey(b)
	msg := make([]byte, 4096)
	b.ResetTimer()
	for range b.N {
		if _, err := SignDeterministic(priv, msg); err != nil {
			b.Fatal(err)
		}
	}
}
