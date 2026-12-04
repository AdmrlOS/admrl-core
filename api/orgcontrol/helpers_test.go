package orgcontrol

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

var update = flag.Bool("update", false, "rewrite the vectors in testdata")

var t0 = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

const (
	testOrg     = "org-test"
	testDelegID = "00112233445566778899aabbccddeeff"
	// Delegations made at key set version 1; version 2 revokes the last.
	v1KeptID    = "10000000000000000000000000000001"
	v1LostID    = "10000000000000000000000000000002"
	v1RevokedID = "ffeeddccbbaa99887766554433221100"
)

// testKey is a signer whose seeds are derived from its kid, so test keys are
// the same on every run. Test keys only.
func testKey(tb testing.TB, kid string) *PrivateKey {
	tb.Helper()
	ed := sha256.Sum256([]byte("admrl-core orgcontrol test ed25519 " + kid))
	ml := sha256.Sum256([]byte("admrl-core orgcontrol test ml-dsa-87 " + kid))
	k, err := newPrivateKey(kid, ed[:], ml[:])
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func keys(tb testing.TB, kids ...string) []*PrivateKey {
	var out []*PrivateKey
	for _, kid := range kids {
		out = append(out, testKey(tb, kid))
	}
	return out
}

func signers(tb testing.TB, kids ...string) []Signer {
	var out []Signer
	for _, k := range keys(tb, kids...) {
		out = append(out, k.Signer())
	}
	return out
}

// Version 1: alice, bob, carol, dave, threshold 2. Version 2: carol removed,
// erin added, threshold 3, delegation v1RevokedID revoked.
func keySetV1(tb testing.TB) *KeySet {
	return &KeySet{Schema: KeySetSchema, Org: testOrg, Version: 1, Threshold: 2, Signers: signers(tb, "alice", "bob", "carol", "dave"),
		Enforce: ModeObserve, NotBefore: t0}
}

func keySetV2(tb testing.TB) *KeySet {
	return &KeySet{Schema: KeySetSchema, Org: testOrg, Version: 2, Threshold: 3, Signers: signers(tb, "alice", "bob", "dave", "erin"),
		Enforce: ModeEnforce, NotBefore: t0.Add(24 * time.Hour), RevokedDelegations: []string{v1RevokedID}}
}

// v1Delegation is the test delegation made at key set version 1 under id.
func v1Delegation(tb testing.TB, id string) *Delegation {
	d := testDelegation(tb)
	d.ID, d.SetVersion = id, 1
	return d
}

func testDelegation(tb testing.TB) *Delegation {
	return &Delegation{Schema: DelegationSchema, ID: testDelegID, Org: testOrg, SetVersion: 2, Delegate: testKey(tb, "ci-1").Signer(),
		Classes: []string{ClassCommand, ClassConfig}, Scope: []string{"fleet-a", "fleet-b"},
		NotBefore: t0.Add(24 * time.Hour), NotAfter: t0.Add(31 * 24 * time.Hour)}
}

func mustEncode[T any](tb testing.TB, f func(*T) ([]byte, error), v *T) []byte {
	tb.Helper()
	b, err := f(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func mustSign(tb testing.TB, f func([]byte, ...*PrivateKey) ([]sigverify.Sig, error), doc []byte, ks ...*PrivateKey) []sigverify.Sig {
	tb.Helper()
	sigs, err := f(doc, ks...)
	if err != nil {
		tb.Fatal(err)
	}
	return sigs
}

// item is one approved thing in a test tree.
type item struct {
	device, fleet, subject string
	content                []byte
}

func testItems(prefix string) []item {
	var out []item
	for i := range 3 {
		out = append(out, item{device: fmt.Sprintf("dev-%d", i+1), fleet: "fleet-a", subject: prefix,
			content: fmt.Appendf(nil, "%s content for dev-%d", prefix, i+1)})
	}
	return out
}

func (it item) query(class string, now time.Time) Query {
	return Query{DeviceID: it.device, FleetID: it.fleet, Class: class, SubjectClass: it.subject, ContentHash: sha256.Sum256(it.content),
		Now: now, ClockTrusted: true}
}

func testNonce(b byte) []byte {
	n := make([]byte, NonceSize)
	for i := range n {
		n[i] = b + byte(i)
	}
	return n
}

// tree returns the root and proofs of items for class.
func tree(tb testing.TB, class string, items []item) ([32]byte, []Proof) {
	tb.Helper()
	var leaves [][32]byte
	for _, it := range items {
		l, err := Leaf(class, it.device, it.subject, sha256.Sum256(it.content))
		if err != nil {
			tb.Fatal(err)
		}
		leaves = append(leaves, l)
	}
	root, proofs, err := BuildTree(leaves)
	if err != nil {
		tb.Fatal(err)
	}
	return root, proofs
}

// headers builds one header per proof.
func headers(tb testing.TB, statement []byte, sigs []sigverify.Sig, d *SignedDelegation, proofs []Proof) [][]byte {
	tb.Helper()
	var out [][]byte
	for _, p := range proofs {
		out = append(out, mustEncode(tb, EncodeHeader, &Header{Statement: statement, Signatures: sigs, Delegation: d,
			LeafIndex: p.Index, TreeSize: p.Size, Path: p.Path}))
	}
	return out
}
