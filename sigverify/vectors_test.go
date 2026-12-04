package sigverify

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

type vector struct {
	Alg  string `json:"alg"`
	Tool string `json:"tool"`
	Pub  string `json:"pub"`
	Msg  string `json:"msg"`
	Sig  string `json:"sig"`
}

func loadVector(t testing.TB, alg string) (pub, msg, sig []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vector-" + alg + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil || v.Alg != alg || v.Tool == "" {
		t.Fatalf("%s: %v %+v", alg, err, v.Alg)
	}
	dec := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return dec(v.Pub), dec(v.Msg), dec(v.Sig)
}

func TestRegistry(t *testing.T) {
	want := []string{AlgEd25519, AlgMLDSA65, AlgMLDSA87, AlgSLHDSASHA2192}
	if got := Algs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Algs() = %v", got)
	}
	for _, c := range []struct {
		alg, family string
		pub, sig    int
		verifyOnly  bool
	}{
		{AlgEd25519, FamilyEC, 32, 64, false},
		{AlgMLDSA87, FamilyLattice, 2592, 4627, false},
		{AlgSLHDSASHA2192, FamilyHash, 48, 16224, false},
		{AlgMLDSA65, FamilyLattice, 1952, 3309, true},
	} {
		a, ok := Lookup(c.alg)
		if !ok || a.Family != c.family || a.PubSize != c.pub || a.SigSize != c.sig || a.VerifyOnly != c.verifyOnly {
			t.Errorf("%s: %+v", c.alg, a)
		}
		// Wrong sizes are false, never a panic.
		if a.Verify(nil, nil, nil) || a.Verify(make([]byte, c.pub+1), nil, make([]byte, c.sig)) {
			t.Errorf("%s: wrong sizes verify", c.alg)
		}
	}
	if _, ok := Lookup("RSA"); ok {
		t.Fatal("RSA registered")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate Register did not panic")
		}
	}()
	Register(AlgEd25519, FamilyEC, 32, 64, func(_, _, _ []byte) bool { return true })
}

func TestFrozenVectors(t *testing.T) {
	for _, alg := range Algs() {
		t.Run(alg, func(t *testing.T) {
			a, _ := Lookup(alg)
			pub, msg, sig := loadVector(t, alg)
			if !a.Verify(pub, msg, sig) {
				t.Fatal("frozen vector does not verify")
			}
			for name, flip := range map[string][]byte{"msg": msg, "sig": sig, "pub": pub} {
				for _, off := range []int{0, len(flip) / 2, len(flip) - 1} {
					flip[off] ^= 0x01
					if a.Verify(pub, msg, sig) {
						t.Errorf("flipped %s byte %d verifies", name, off)
					}
					flip[off] ^= 0x01
				}
			}
		})
	}
}

// openssl finds an OpenSSL that has ML-DSA and SLH-DSA (3.5 or later).
func openssl(t *testing.T) string {
	t.Helper()
	cands := []string{"/opt/homebrew/bin/openssl"}
	if p, err := exec.LookPath("openssl"); err == nil {
		cands = append(cands, p)
	}
	for _, p := range cands {
		if exec.Command(p, "genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", filepath.Join(t.TempDir(), "k")).Run() == nil {
			return p
		}
	}
	t.Skip("no OpenSSL with SLH-DSA")
	return ""
}

// TestOpenSSLCrossCheck signs random messages with OpenSSL and verifies them
// through the registry. Skipped when no suitable openssl is installed.
func TestOpenSSLCrossCheck(t *testing.T) {
	bin := openssl(t)
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	for _, alg := range Algs() {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir() // the private key is removed with it
			key, der := filepath.Join(dir, "key.pem"), filepath.Join(dir, "pub.der")
			name := alg
			if alg == AlgEd25519 {
				name = "ED25519"
			}
			run("genpkey", "-algorithm", name, "-out", key)
			run("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", der)
			spki, err := os.ReadFile(der)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := Lookup(alg)
			pub := spki[len(spki)-a.PubSize:]
			for _, size := range []int{1, 33, 1000, 70000} {
				msg := make([]byte, size)
				rand.Read(msg)
				mf, sf := filepath.Join(dir, "msg"), filepath.Join(dir, "sig")
				if err := os.WriteFile(mf, msg, 0o600); err != nil {
					t.Fatal(err)
				}
				run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", mf, "-out", sf)
				sig, err := os.ReadFile(sf)
				if err != nil {
					t.Fatal(err)
				}
				if !a.Verify(pub, msg, sig) {
					t.Fatalf("%d-byte message: OpenSSL signature does not verify", size)
				}
				msg[0] ^= 1
				if a.Verify(pub, msg, sig) {
					t.Fatalf("%d-byte message: altered message verifies", size)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, alg := range Algs() {
		b.Run(alg, func(b *testing.B) {
			a, _ := Lookup(alg)
			pub, msg, sig := loadVector(b, alg)
			for range b.N {
				if !a.Verify(pub, msg, sig) {
					b.Fatal("verify failed")
				}
			}
		})
	}
	// Verify of one complete triple set (release, no witness).
	b.Run("triple", func(b *testing.B) {
		s := newSigners(b)
		trust := []Entry{s.entry("b", RoleBuild, true, true)}
		sigs := s.sign("b", true, true, true)
		for range b.N {
			if _, err := Verify(trust, nil, PurposeRelease, s.msg, sigs); err != nil {
				b.Fatal(err)
			}
		}
	})
}
