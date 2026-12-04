package translog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Roots of the transparency-dev/merkle reference tree (leaf inputs "", 00,
// 10, 2021, 3031, 40414243, 5051525354555657, 606162636465666768696a6b6c6d6e6f),
// an implementation independent of this one.
func TestRootReference(t *testing.T) {
	inputs := []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	var leaves [][]byte
	for i, in := range inputs {
		leaves = append(leaves, unhex(t, in))
		if got := hex.EncodeToString(Root(leaves)); got != roots[i] {
			t.Errorf("root of %d leaves: %s, want %s", i+1, got, roots[i])
		}
	}
	if got := hex.EncodeToString(Root(nil)); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("empty root %s", got)
	}
}

func testLeaves(n int) [][]byte {
	var out [][]byte
	for i := range n {
		h := sha256.Sum256(fmt.Appendf(nil, "admiral-release-log test leaf %d", i))
		out = append(out, h[:])
	}
	return out
}

// Every path of every tree up to 33 leaves verifies, at its index only, and
// is exactly as long as it must be.
func TestPathRoundTrip(t *testing.T) {
	for n := 1; n <= 33; n++ {
		leaves := testLeaves(n)
		root := Root(leaves)
		for i := range uint64(n) {
			path := Path(leaves, i)
			lh := leafHash(leaves[i])
			if !bytes.Equal(rootFromPath(lh, i, uint64(n), path), root) {
				t.Fatalf("n=%d i=%d: path does not verify", n, i)
			}
			if !bytes.Equal(InclusionRoot(leaves[i], i, uint64(n), path), root) || InclusionRoot(leaves[i], uint64(n), uint64(n), path) != nil ||
				InclusionRoot(leaves[i], 0, 0, nil) != nil {
				t.Fatalf("n=%d i=%d: InclusionRoot", n, i)
			}
			if n > 1 && rootFromPath(lh, (i+1)%uint64(n), uint64(n), path) != nil &&
				bytes.Equal(rootFromPath(lh, (i+1)%uint64(n), uint64(n), path), root) {
				t.Fatalf("n=%d i=%d: path verifies at another index", n, i)
			}
			if len(path) > 0 && rootFromPath(lh, i, uint64(n), path[:len(path)-1]) != nil {
				t.Fatalf("n=%d i=%d: short path accepted", n, i)
			}
			if rootFromPath(lh, i, uint64(n), append(path, root)) != nil {
				t.Fatalf("n=%d i=%d: long path accepted", n, i)
			}
		}
		if Path(leaves, uint64(n)) != nil {
			t.Fatalf("n=%d: path outside the tree", n)
		}
	}
}

type vectorFile struct {
	Cases []vectorCase `json:"cases"`
}

type vectorCase struct {
	Leaves []string `json:"leaves"`
	Index  uint64   `json:"index"`
	Root   string   `json:"root"`
	Path   []string `json:"path"`
}

func hexList(bs [][]byte) []string {
	out := []string{}
	for _, b := range bs {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

// testdata/vectors.json is shared with the Python release log; regenerate
// with go test -run TestVectors -update.
func TestVectors(t *testing.T) {
	var want vectorFile
	for _, n := range []int{1, 2, 3, 7, 8} {
		leaves := testLeaves(n)
		for i := range uint64(n) {
			want.Cases = append(want.Cases, vectorCase{Leaves: hexList(leaves), Index: i, Root: hex.EncodeToString(Root(leaves)), Path: hexList(Path(leaves, i))})
		}
	}
	const file = "testdata/vectors.json"
	if *update {
		b, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var got vectorFile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("testdata/vectors.json differs from this implementation")
	}
	// Check the file on its own terms too: each path leads to its root.
	for _, c := range got.Cases {
		var path [][]byte
		for _, p := range c.Path {
			path = append(path, unhex(t, p))
		}
		lh := leafHash(unhex(t, c.Leaves[c.Index]))
		if !bytes.Equal(rootFromPath(lh, c.Index, uint64(len(c.Leaves)), path), unhex(t, c.Root)) {
			t.Fatalf("vector %d/%d does not verify", c.Index, len(c.Leaves))
		}
	}
}

// fixture is a tree of manifests with a proof for leaf idx signed by a
// legacy Ed25519 witness entry.
type fixture struct {
	manifests [][]byte
	key       ed25519.PrivateKey
	entry     sigverify.Entry
}

func newFixture(t testing.TB, n int) *fixture {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{key: key, entry: sigverify.Entry{KeyID: "w1", Role: sigverify.RoleWitness, Pub: sigverify.Base64URL(pub)}}
	for i := range n {
		f.manifests = append(f.manifests, fmt.Appendf(nil, `{"schema":"admiral.system-manifest/v1","version":"%d"}`, i))
	}
	return f
}

func (f *fixture) proof(idx uint64) *Proof {
	var leaves [][]byte
	for _, m := range f.manifests {
		h := sha256.Sum256(m)
		leaves = append(leaves, h[:])
	}
	p := &Proof{LogID: "staging-1", TreeSize: uint64(len(leaves)), LeafIndex: idx, Path: Path(leaves, idx), Root: Root(leaves)}
	p.Signatures = []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "w1", Sig: ed25519.Sign(f.key, p.Statement())}}
	return p
}

func TestStatement(t *testing.T) {
	p := &Proof{LogID: "staging-1", TreeSize: 18446744073709551615, Root: bytes.Repeat([]byte{0xab}, 32)}
	want := "admiral-release-log/v1\nlog=staging-1\nsize=18446744073709551615\nroot=" + strings.Repeat("ab", 32) + "\n"
	if got := string(p.Statement()); got != want {
		t.Fatalf("statement %q", got)
	}
}

func TestVerify(t *testing.T) {
	f := newFixture(t, 7)
	trust := []sigverify.Entry{f.entry}
	for i := range uint64(7) {
		if err := Verify(trust, nil, f.manifests[i], f.proof(i)); err != nil {
			t.Fatalf("leaf %d: %v", i, err)
		}
	}
	if trust[0].Role != sigverify.RoleWitness {
		t.Fatal("Verify changed the caller's entries")
	}
	resign := func(p *Proof) *Proof {
		p.Signatures = []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "w1", Sig: ed25519.Sign(f.key, p.Statement())}}
		return p
	}
	mut := map[string]struct {
		manifest []byte
		p        *Proof
		want     error
	}{
		"other manifest":        {f.manifests[3], f.proof(2), ErrInclusion},
		"index moved, resigned": {f.manifests[2], resign(func() *Proof { p := f.proof(2); p.LeafIndex = 3; return p }()), ErrInclusion},
		// Leaf 2 has the same path shape in trees of 7 and 8 leaves: only the
		// signed head binds the size.
		"size grown":                {f.manifests[2], func() *Proof { p := f.proof(2); p.TreeSize = 8; return p }(), sigverify.ErrNotVerified},
		"size shrunk, resigned":     {f.manifests[2], resign(func() *Proof { p := f.proof(2); p.TreeSize = 4; return p }()), ErrInclusion},
		"path cut, resigned":        {f.manifests[2], resign(func() *Proof { p := f.proof(2); p.Path = p.Path[:2]; return p }()), ErrInclusion},
		"path hash flipped":         {f.manifests[2], func() *Proof { p := f.proof(2); p.Path[1][0] ^= 1; return p }(), ErrInclusion},
		"root replaced, resigned":   {f.manifests[2], resign(func() *Proof { p := f.proof(2); p.Root = f.proof(1).Path[0]; return p }()), ErrInclusion},
		"head signed by nobody":     {f.manifests[2], func() *Proof { p := f.proof(2); p.Signatures[0].KeyID = "w2"; return p }(), sigverify.ErrNotVerified},
		"head signature over other": {f.manifests[2], func() *Proof { p := f.proof(2); p.LogID = "staging-2"; return p }(), sigverify.ErrNotVerified},
		"no signatures":             {f.manifests[2], func() *Proof { p := f.proof(2); p.Signatures = nil; return p }(), sigverify.ErrNotVerified},
	}
	for name, c := range mut {
		if err := Verify(trust, nil, c.manifest, c.p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := Verify(nil, nil, f.manifests[2], f.proof(2)); !errors.Is(err, sigverify.ErrNotVerified) {
		t.Errorf("no witness entries: %v", err)
	}
	if err := Verify(trust, nil, f.manifests[2], nil); err == nil {
		t.Error("nil proof accepted")
	}
	bad := f.proof(2)
	bad.Root = bad.Root[:31]
	if err := Verify(trust, nil, f.manifests[2], bad); err == nil || errors.Is(err, ErrInclusion) {
		t.Errorf("short root: %v", err)
	}
	// The policy is applied: revoking the witness kid fails the head.
	pol := sigverify.DefaultPolicy()
	pol.Sequence, pol.Revoked.Kids = 1, []string{"w1"}
	if err := Verify(trust, pol, f.manifests[2], f.proof(2)); !errors.Is(err, sigverify.ErrNotVerified) {
		t.Errorf("revoked witness: %v", err)
	}
}

// Two witness entries with keys count as one role: either completes alone.
// The ML-DSA-87 entry has no hash key, so release needs SLH-DSA revoked.
func TestVerifyOneRole(t *testing.T) {
	f := newFixture(t, 3)
	m, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pub2, key2, _ := ed25519.GenerateKey(nil)
	e2 := sigverify.Entry{KeyID: "w2", Role: sigverify.RoleWitness, Pub: sigverify.Base64URL(pub2), Keys: []sigverify.Key{{Alg: sigverify.AlgMLDSA87, Key: m.PublicKey().Bytes()}}}
	p := f.proof(1)
	ms, err := m.Sign(nil, p.Statement(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Signatures = []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "w2", Sig: ed25519.Sign(key2, p.Statement())}, {Alg: sigverify.AlgMLDSA87, KeyID: "w2", Sig: ms}}
	trust := []sigverify.Entry{f.entry, e2}
	pol := sigverify.DefaultPolicy()
	pol.Sequence, pol.Revoked.Algs = 1, []string{sigverify.AlgSLHDSASHA2192}
	if err := Verify(trust, pol, f.manifests[1], p); err != nil {
		t.Fatal(err)
	}
	if err := Verify(trust, nil, f.manifests[1], p); !errors.Is(err, sigverify.ErrNotVerified) {
		t.Fatalf("hash family required by default: %v", err)
	}
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseProof(t *testing.T) {
	f := newFixture(t, 8)
	want := f.proof(5)
	good := encode(t, want)
	got, err := ParseProof(good)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %v", err)
	}
	if err := Verify([]sigverify.Entry{f.entry}, nil, f.manifests[5], got); err != nil {
		t.Fatal(err)
	}
	// Tree of one leaf: empty path, encoded as null or [].
	one := newFixture(t, 1)
	p1 := one.proof(0)
	for _, b := range [][]byte{encode(t, p1), bytes.Replace(encode(t, p1), []byte{0x04, 0xf6}, []byte{0x04, 0x80}, 1)} {
		if got, err := ParseProof(b); err != nil || Verify([]sigverify.Entry{one.entry}, nil, one.manifests[0], got) != nil {
			t.Fatalf("one leaf %x: %v", b, err)
		}
	}

	with := func(m func(p *Proof)) []byte {
		p := f.proof(5)
		m(p)
		return encode(t, p)
	}
	asMap := func(extra map[any]any) []byte {
		m := map[any]any{1: want.LogID, 2: want.TreeSize, 3: want.LeafIndex, 4: want.Path, 5: want.Root, 6: want.Signatures}
		for k, v := range extra {
			m[k] = v
		}
		return encode(t, m)
	}
	dup := append([]byte{0xa7}, good[1:]...)
	dup = append(dup, 0x01, 0x61, 'x')
	if good[0] != 0xa6 {
		t.Fatalf("unexpected header %x", good[0])
	}
	bad := map[string][]byte{
		"empty":              nil,
		"trailing byte":      append(append([]byte(nil), good...), 0),
		"unknown key":        asMap(map[any]any{7: 1}),
		"text key":           asMap(map[any]any{"LogID": "x"}),
		"text keys only":     encode(t, map[string]any{"LogID": want.LogID, "TreeSize": want.TreeSize, "LeafIndex": want.LeafIndex, "Path": want.Path, "Root": want.Root}),
		"unknown sig key":    asMap(map[any]any{6: []map[int]any{{1: sigverify.AlgEd25519, 2: "w1", 3: make([]byte, 64), 4: 1}}}),
		"duplicate key":      dup,
		"tagged":             append([]byte{0xc0}, good...),
		"not a map":          encode(t, []int{1}),
		"root 31 bytes":      with(func(p *Proof) { p.Root = p.Root[:31] }),
		"root 33 bytes":      with(func(p *Proof) { p.Root = append(p.Root, 0) }),
		"path hash 31":       with(func(p *Proof) { p.Path[0] = p.Path[0][:31] }),
		"path too long":      with(func(p *Proof) { p.Path = make([][]byte, MaxPath+1); fill(p.Path) }),
		"empty log id":       with(func(p *Proof) { p.LogID = "" }),
		"long log id":        with(func(p *Proof) { p.LogID = strings.Repeat("a", MaxLogID+1) }),
		"newline in log id":  with(func(p *Proof) { p.LogID = "a\nsize=1" }),
		"space in log id":    with(func(p *Proof) { p.LogID = "a b" }),
		"zero tree":          with(func(p *Proof) { p.TreeSize, p.LeafIndex = 0, 0 }),
		"index outside":      with(func(p *Proof) { p.LeafIndex = p.TreeSize }),
		"too many sigs":      with(func(p *Proof) { p.Signatures = make([]sigverify.Sig, sigverify.MaxSigs+1) }),
		"negative tree size": asMap(map[any]any{2: -1}),
		"too large":          make([]byte, MaxProofSize+1),
	}
	for name, b := range bad {
		if _, err := ParseProof(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// At the bound: 64 path hashes and 16 signatures fit in MaxProofSize
	// only if the signatures are small; a full witness triple fits.
	full := f.proof(5)
	full.Signatures = []sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: "w1", Sig: make([]byte, 64)}, {Alg: sigverify.AlgMLDSA87, KeyID: "w1", Sig: make([]byte, 4627)}, {Alg: sigverify.AlgSLHDSASHA2192, KeyID: "w1", Sig: make([]byte, 16224)}}
	full.Path = make([][]byte, MaxPath)
	fill(full.Path)
	if b := encode(t, full); len(b) > MaxProofSize {
		t.Fatalf("a full triple proof is %d bytes", len(b))
	} else if _, err := ParseProof(b); err != nil {
		t.Fatal(err)
	}
}

func fill(path [][]byte) {
	for i := range path {
		path[i] = make([]byte, 32)
	}
}

func FuzzParseProof(f *testing.F) {
	fx := newFixture(f, 7)
	for i := range uint64(7) {
		b, _ := cbor.Marshal(fx.proof(i))
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := ParseProof(in)
		if err != nil {
			return
		}
		// Whatever parses re-encodes to something that parses the same.
		b, err := cbor.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ParseProof(b)
		if err != nil || !reflect.DeepEqual(p, q) {
			t.Fatalf("re-parse: %v", err)
		}
		_ = Verify([]sigverify.Entry{fx.entry}, nil, []byte("m"), p)
	})
}
