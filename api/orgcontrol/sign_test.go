package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

func TestPrivateKeyRedacted(t *testing.T) {
	k, err := GenerateSigner("alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	file := k.MarshalFile()
	var f keyFile
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	secrets := []string{hex.EncodeToString(f.Ed25519), hex.EncodeToString(f.MLDSA87), string(mustJSON(t, f.Ed25519)), string(mustJSON(t, f.MLDSA87))}
	type holder struct {
		Key *PrivateKey
		Val PrivateKey
	}
	outs := []string{
		fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %q %x", k, k, k, k, k, k),
		fmt.Sprintf("%v %+v %#v", *k, *k, *k), fmt.Sprintf("%+v %#v", holder{k, *k}, holder{k, *k}),
		string(mustJSON(t, k)), string(mustJSON(t, holder{Key: k})),
	}
	for _, out := range outs {
		for _, s := range secrets {
			if strings.Contains(out, strings.Trim(s, `"`)) {
				t.Fatalf("private key printed: %s", out)
			}
		}
	}
	if !strings.Contains(outs[0], "redacted") {
		t.Fatalf("String: %s", outs[0])
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPrivateKeyFile(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 64)
	k, err := GenerateSigner("ops@example", bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	file := k.MarshalFile()
	if !strings.HasPrefix(string(file), `{"schema":"admiral.org-signer-key/v1","kid":"ops@example","ed25519_seed":"BwcH`) {
		t.Fatalf("layout %s", file)
	}
	back, err := ParsePrivateKey(file)
	if err != nil || back.KID() != "ops@example" {
		t.Fatal(err)
	}
	if a, b := mustJSON(t, k.Signer()), mustJSON(t, back.Signer()); !bytes.Equal(a, b) {
		t.Fatal("public keys differ after the round trip")
	}
	// Same seeds, same keys.
	again, _ := GenerateSigner("ops@example", bytes.NewReader(seed))
	if !bytes.Equal(again.MarshalFile(), file) {
		t.Fatal("not derived from the reader")
	}
	for name, b := range map[string][]byte{
		"empty":     nil,
		"big":       make([]byte, MaxPrivateKeySize+1),
		"schema":    bytes.Replace(file, []byte("key/v1"), []byte("key/v2"), 1),
		"kid":       bytes.Replace(file, []byte("ops@example"), []byte("ops example"), 1),
		"short":     bytes.Replace(file, []byte(`"ed25519_seed":"BwcH`), []byte(`"ed25519_seed":"`), 1),
		"unknown":   append(bytes.Clone(file[:len(file)-1]), []byte(`,"x":1}`)...),
		"duplicate": append(bytes.Clone(file[:len(file)-1]), []byte(`,"kid":"ops@example"}`)...),
		"spaces":    append([]byte(" "), file...),
	} {
		if _, err := ParsePrivateKey(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := GenerateSigner("a", bytes.NewReader(seed[:63])); err == nil {
		t.Fatal("short reader")
	}
	if _, err := GenerateSigner("a b", nil); err == nil {
		t.Fatal("bad kid")
	}
	if _, err := newPrivateKey("a", seed[:31], seed[:32]); err == nil {
		t.Fatal("short Ed25519 seed")
	}
	if _, err := newPrivateKey("a", seed[:32], seed[:31]); err == nil {
		t.Fatal("short ML-DSA seed")
	}
}

func TestSignRefusesInvalid(t *testing.T) {
	k := testKey(t, "alice")
	if _, err := SignKeySet([]byte("{}"), k); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := SignDelegation([]byte("{}"), k); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := SignApproval([]byte{0xa0}, k); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	doc := mustEncode(t, EncodeKeySet, keySetV1(t))
	if _, err := SignKeySet(doc); err == nil {
		t.Fatal("signed with no keys")
	}
	sigs := mustSign(t, SignKeySet, doc, k)
	if len(sigs) != 2 || sigs[0].Alg != sigverify.AlgEd25519 || sigs[1].Alg != sigverify.AlgMLDSA87 || sigs[0].KeyID != "alice" {
		t.Fatalf("sigs %+v", sigs)
	}
	// Ed25519 is deterministic; ML-DSA-87 is hedged (two signatures of the
	// same message differ, both verify).
	again := mustSign(t, SignKeySet, doc, k)
	if !bytes.Equal(sigs[0].Sig, again[0].Sig) || bytes.Equal(sigs[1].Sig, again[1].Sig) {
		t.Fatal("signing mode changed")
	}
	if got := signedBy([]Signer{k.Signer()}, KeySetSignedBytes(doc), again); len(got) != 1 {
		t.Fatal("hedged signature does not verify")
	}
}

func TestBuildTree(t *testing.T) {
	if _, _, err := BuildTree(nil); err == nil {
		t.Fatal("empty tree")
	}
	if _, _, err := BuildTree(make([][32]byte, MaxTreeLeaves+1)); err == nil {
		t.Fatal("tree over the cap")
	}
	for n := 1; n <= 9; n++ {
		var leaves [][32]byte
		var ls [][]byte
		for i := range n {
			l := sha256.Sum256([]byte{byte(i)})
			leaves = append(leaves, l)
			ls = append(ls, l[:])
		}
		root, proofs, err := BuildTree(leaves)
		if err != nil || !bytes.Equal(root[:], translog.Root(ls)) || len(proofs) != n {
			t.Fatalf("n=%d: %v", n, err)
		}
		for i, p := range proofs {
			if p.Index != uint64(i) || p.Size != uint64(n) || !bytes.Equal(translog.InclusionRoot(leaves[i][:], p.Index, p.Size, p.Path), root[:]) {
				t.Fatalf("n=%d i=%d: proof does not verify", n, i)
			}
		}
	}
}

func BenchmarkBuildTree(b *testing.B) {
	for _, n := range []int{100, 1000, 4096} {
		leaves := make([][32]byte, n)
		for i := range leaves {
			leaves[i] = sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for range b.N {
				if _, _, err := BuildTree(leaves); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	set, err := ParseKeySet(mustEncode(b, EncodeKeySet, keySetV2(b)))
	if err != nil {
		b.Fatal(err)
	}
	items := testItems("desired")
	root, proofs := tree(b, ClassCommand, items)
	st := statement(ClassCommand, issued)
	st.Root = root[:]
	stb, _ := EncodeStatement(&st)
	sigs, _ := SignApproval(stb, keys(b, "alice", "bob", "dave")...)
	h := headers(b, stb, sigs, nil, proofs)[0]
	q := Query{DeviceID: items[0].device, FleetID: items[0].fleet, Class: ClassCommand, SubjectClass: items[0].subject,
		ContentHash: sha256.Sum256(items[0].content), Now: issued, ClockTrusted: true}
	for range b.N {
		if _, err := Verify(set, h, q); err != nil {
			b.Fatal(err)
		}
	}
}
