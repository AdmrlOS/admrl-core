package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// The vectors in testdata are JSON with hex. Documents, statements, leaves,
// roots and headers are rebuilt here from fixed inputs and must equal the
// files byte for byte (frozen format). ML-DSA-87 signing is hedged, so the
// signatures are not reproducible: they are read from the files and only
// verified (run with -update to sign afresh).

type vecSig struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	Sig string `json:"sig_hex"`
}

type docVector struct {
	Description string   `json:"description"`
	Prefix      string   `json:"signed_bytes_prefix"`
	VerifyWith  string   `json:"verify_with,omitempty"` // vector file of the key set that must have signed it
	Document    string   `json:"document"`
	DocumentHex string   `json:"document_hex"`
	Signatures  []vecSig `json:"signatures"`
	Fingerprint string   `json:"fingerprint_hex,omitempty"`
	// Expect names the sentinel VerifyDelegation returns under VerifyWith;
	// empty when it verifies.
	Expect string `json:"expect,omitempty"`
}

type vecItem struct {
	DeviceID     string   `json:"device_id"`
	FleetID      string   `json:"fleet_id"`
	SubjectClass string   `json:"subject_class"`
	Content      string   `json:"content_hex"`
	Leaf         string   `json:"leaf_hex"`
	LeafIndex    uint64   `json:"leaf_index"`
	TreeSize     uint64   `json:"tree_size"`
	Path         []string `json:"path_hex"`
	Header       string   `json:"header_hex"`
}

type approvalVector struct {
	Description string    `json:"description"`
	Prefix      string    `json:"signed_bytes_prefix"`
	KeySet      string    `json:"key_set"`
	Delegation  string    `json:"delegation,omitempty"`
	Class       string    `json:"class"`
	Statement   string    `json:"statement_hex"`
	Signatures  []vecSig  `json:"signatures"`
	Root        string    `json:"root_hex"`
	Now         int64     `json:"now"`
	Items       []vecItem `json:"items"`
	Signers     []string  `json:"signers"`
	// Refused are headers for the first item with the same statement and
	// signatures under another delegation, and the sentinel Verify returns.
	Refused []vecRefusal `json:"refused,omitempty"`
}

type vecRefusal struct {
	Delegation string `json:"delegation"`
	DeviceID   string `json:"device_id"`
	Header     string `json:"header_hex"`
	Expect     string `json:"expect"`
}

// refusal is the input of one vecRefusal.
type refusal struct {
	file   string
	d      *SignedDelegation
	expect string
}

var sentinels = map[string]error{"ErrDelegThreshold": ErrDelegThreshold, "ErrRevoked": ErrRevoked}

func toVec(sigs []sigverify.Sig) []vecSig {
	var out []vecSig
	for _, s := range sigs {
		out = append(out, vecSig{Alg: s.Alg, KID: s.KeyID, Sig: hex.EncodeToString(s.Sig)})
	}
	return out
}

func fromVec(t *testing.T, vs []vecSig) []sigverify.Sig {
	var out []sigverify.Sig
	for _, v := range vs {
		out = append(out, sigverify.Sig{Alg: v.Alg, KeyID: v.KID, Sig: unhex(t, v.Sig)})
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hexes(bs [][]byte) []string {
	out := []string{}
	for _, b := range bs {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

// vecSigs returns the signatures stored in testdata/name. With -update it
// keeps them while they are exactly one valid pair per key of ks over msg
// (domain prefix included), and signs afresh otherwise, so files whose
// documents did not change keep their bytes.
func vecSigs(t *testing.T, name string, sign func([]byte, ...*PrivateKey) ([]sigverify.Sig, error), doc, msg []byte, ks ...*PrivateKey) []sigverify.Sig {
	t.Helper()
	var v struct {
		Signatures []vecSig `json:"signatures"`
	}
	raw, err := os.ReadFile("testdata/" + name)
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if !*update {
		if err != nil {
			t.Fatal(err)
		}
		return fromVec(t, v.Signatures)
	}
	var pub []Signer
	for _, k := range ks {
		pub = append(pub, k.Signer())
	}
	if stored := fromVec(t, v.Signatures); err == nil && len(stored) == 2*len(ks) && len(signedBy(pub, msg, stored)) == len(ks) {
		return stored
	}
	return mustSign(t, sign, doc, ks...)
}

// golden compares v's JSON with testdata/name (rewritten with -update).
func golden(t *testing.T, name string, v any) []byte {
	t.Helper()
	got, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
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
		t.Fatalf("%s drift: an encoding changed; run go test ./api/orgcontrol -run TestVectors -update only for an intended format change", path)
	}
	return want
}

func docVec(t *testing.T, name, desc, prefix, verifyWith string, doc []byte, sigs []sigverify.Sig, fp bool, expect string) {
	t.Helper()
	v := docVector{Description: desc, Prefix: prefix, VerifyWith: verifyWith, Document: string(doc), DocumentHex: hex.EncodeToString(doc),
		Signatures: toVec(sigs), Expect: expect}
	if fp {
		f := sha256.Sum256(doc)
		v.Fingerprint = hex.EncodeToString(f[:])
	}
	golden(t, name, v)
}

func approvalVec(t *testing.T, name, desc string, class string, st Statement, items []item, delegFile string, d *SignedDelegation, ks []*PrivateKey,
	now time.Time, refused ...refusal) {
	t.Helper()
	root, proofs := tree(t, class, items)
	st.Root = root[:]
	stb := mustEncode(t, EncodeStatement, &st)
	sigs := vecSigs(t, name, SignApproval, stb, ApprovalSignedBytes(stb), ks...)
	v := approvalVector{Description: desc, Prefix: ApprovalDomain, KeySet: "keyset-v2.json", Delegation: delegFile, Class: class,
		Statement: hex.EncodeToString(stb), Signatures: toVec(sigs), Root: hex.EncodeToString(root[:]), Now: now.Unix()}
	for _, r := range refused {
		h := headers(t, stb, sigs, r.d, proofs[:1])[0]
		v.Refused = append(v.Refused, vecRefusal{Delegation: r.file, DeviceID: items[0].device, Header: hex.EncodeToString(h), Expect: r.expect})
	}
	for i, h := range headers(t, stb, sigs, d, proofs) {
		it := items[i]
		leaf, _ := Leaf(class, it.device, it.subject, sha256.Sum256(it.content))
		v.Items = append(v.Items, vecItem{DeviceID: it.device, FleetID: it.fleet, SubjectClass: it.subject, Content: hex.EncodeToString(it.content),
			Leaf: hex.EncodeToString(leaf[:]), LeafIndex: proofs[i].Index, TreeSize: proofs[i].Size, Path: hexes(proofs[i].Path), Header: hex.EncodeToString(h)})
	}
	for _, k := range ks {
		v.Signers = append(v.Signers, k.KID())
	}
	golden(t, name, v)
}

func TestVectors(t *testing.T) {
	// Build (and with -update, sign) in dependency order.
	v1 := mustEncode(t, EncodeKeySet, keySetV1(t))
	v1sigs := vecSigs(t, "keyset-v1.json", SignKeySet, v1, KeySetSignedBytes(v1), keys(t, "alice", "carol")...)
	docVec(t, "keyset-v1.json", "Key set version 1: alice, bob, carol, dave, threshold 2; signed by alice and carol.", KeySetDomain, "", v1, v1sigs, true, "")

	v2 := mustEncode(t, EncodeKeySet, keySetV2(t))
	// alice, bob and dave meet version 1's threshold (2) and version 2's (3).
	// One pair per signer counts for both.
	v2sigs := vecSigs(t, "keyset-v2.json", SignKeySet, v2, KeySetSignedBytes(v2), keys(t, "alice", "bob", "dave")...)
	docVec(t, "keyset-v2.json", "Key set version 2: carol removed, erin added, threshold 3, enforce, delegation "+v1RevokedID+" revoked; signed by alice, bob and dave (3 of v1, 3 of v2).",
		KeySetDomain, "keyset-v1.json", v2, v2sigs, true, "")

	deleg := func(name, desc string, d *Delegation, expect string, kids ...string) *SignedDelegation {
		doc := mustEncode(t, EncodeDelegation, d)
		sigs := vecSigs(t, name, SignDelegation, doc, DelegationSignedBytes(doc), keys(t, kids...)...)
		docVec(t, name, desc, DelegationDomain, "keyset-v2.json", doc, sigs, false, expect)
		return &SignedDelegation{Doc: doc, Signatures: sigs}
	}
	d2 := deleg("delegation.json", "Delegation to ci-1 under key set version 2: classes command and config, fleets fleet-a and fleet-b, 30 days; signed by bob, dave and erin.",
		testDelegation(t), "", "bob", "dave", "erin")
	// Made at version 1 and checked against version 2's signers and
	// threshold (C-D17).
	kept := deleg("delegation-v1.json", "Delegation to ci-1 made at key set version 1; signed by alice, bob and dave, who are all in version 2: verifies under version 2 (3 of 3).",
		v1Delegation(t, v1KeptID), "", "alice", "bob", "dave")
	lost := deleg("delegation-v1-below-threshold.json", "Delegation made at key set version 1; signed by alice, bob and carol: carol is not in version 2, so 2 of 3 and refused there.",
		v1Delegation(t, v1LostID), "ErrDelegThreshold", "alice", "bob", "carol")
	revoked := deleg("delegation-v1-revoked.json", "Delegation made at key set version 1; signed by alice, bob and dave (3 of 3 in version 2), but its id is in version 2's revoked_delegations.",
		v1Delegation(t, v1RevokedID), "ErrRevoked", "alice", "bob", "dave")

	issued := t0.Add(48 * time.Hour)
	approvalVec(t, "approval-delegate.json", "Config approval over three devices, signed by delegate ci-1.", ClassConfig,
		Statement{Org: testOrg, SetVersion: 2, Class: ClassConfig, Issued: issued.Unix(), Expires: issued.Add(7 * 24 * time.Hour).Unix(), Nonce: testNonce(0x40)},
		testItems("desired"), "delegation.json", d2, keys(t, "ci-1"), issued.Add(time.Hour))
	approvalVec(t, "approval-threshold.json", "Command approval over three devices, signed by alice, dave and erin (threshold 3 of key set version 2).", ClassCommand,
		Statement{Org: testOrg, SetVersion: 2, Class: ClassCommand, Issued: issued.Unix(), Expires: issued.Add(time.Hour).Unix(), Nonce: testNonce(0x50)},
		testItems("container"), "", nil, keys(t, "alice", "dave", "erin"), issued.Add(10*time.Minute))
	approvalVec(t, "approval-delegate-v1.json", "Config approval made at key set version 1 by delegate ci-1 under delegation-v1.json, verified under version 2. "+
		"The refused headers carry the same statement and signatures under the other two version 1 delegations.", ClassConfig,
		Statement{Org: testOrg, SetVersion: 1, Class: ClassConfig, Issued: issued.Unix(), Expires: issued.Add(7 * 24 * time.Hour).Unix(), Nonce: testNonce(0x60)},
		testItems("desired"), "delegation-v1.json", kept, keys(t, "ci-1"), issued.Add(time.Hour),
		refusal{"delegation-v1-below-threshold.json", lost, "ErrDelegThreshold"}, refusal{"delegation-v1-revoked.json", revoked, "ErrRevoked"})

	t.Run("verify from the files alone", func(t *testing.T) { verifyVectorFiles(t) })
}

func readVec(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func verifyVectorFiles(t *testing.T) {
	var kv1, kv2, dv docVector
	readVec(t, "keyset-v1.json", &kv1)
	readVec(t, "keyset-v2.json", &kv2)
	readVec(t, "delegation.json", &dv)
	for _, v := range []docVector{kv1, kv2, dv} {
		if string(unhex(t, v.DocumentHex)) != v.Document {
			t.Fatalf("%s: document and document_hex differ", v.Description)
		}
	}
	set1, err := VerifyFirst(unhex(t, kv1.DocumentHex), fromVec(t, kv1.Signatures))
	if err != nil {
		t.Fatal(err)
	}
	if fp := set1.Fingerprint(); hex.EncodeToString(fp[:]) != kv1.Fingerprint {
		t.Fatal("fingerprint v1")
	}
	set2, err := VerifyNext(set1, unhex(t, kv2.DocumentHex), fromVec(t, kv2.Signatures))
	if err != nil {
		t.Fatal(err)
	}
	if fp := set2.Fingerprint(); hex.EncodeToString(fp[:]) != kv2.Fingerprint || set2.Enforce != ModeEnforce {
		t.Fatal("fingerprint v2")
	}
	d, err := VerifyDelegation(set2, unhex(t, dv.DocumentHex), fromVec(t, dv.Signatures))
	if err != nil || d.ID != testDelegID {
		t.Fatalf("delegation: %v", err)
	}
	delegIDs := map[string]string{"delegation.json": testDelegID}
	for _, name := range []string{"delegation-v1.json", "delegation-v1-below-threshold.json", "delegation-v1-revoked.json"} {
		var v docVector
		readVec(t, name, &v)
		d, err := VerifyDelegation(set2, unhex(t, v.DocumentHex), fromVec(t, v.Signatures))
		if !errors.Is(err, sentinels[v.Expect]) || string(unhex(t, v.DocumentHex)) != v.Document {
			t.Fatalf("%s: got %v, want %s", name, err, v.Expect)
		}
		if err == nil {
			if d.SetVersion != 1 {
				t.Fatalf("%s: set version %d", name, d.SetVersion)
			}
			delegIDs[name] = d.ID
		}
	}
	for _, name := range []string{"approval-delegate.json", "approval-threshold.json", "approval-delegate-v1.json"} {
		var av approvalVector
		readVec(t, name, &av)
		for _, it := range av.Items {
			q := Query{DeviceID: it.DeviceID, FleetID: it.FleetID, Class: av.Class, SubjectClass: it.SubjectClass,
				ContentHash: sha256.Sum256(unhex(t, it.Content)), Now: time.Unix(av.Now, 0), ClockTrusted: true}
			acc, err := Verify(set2, unhex(t, it.Header), q)
			if err != nil {
				t.Fatalf("%s %s: %v", name, it.DeviceID, err)
			}
			if hex.EncodeToString(acc.Leaf[:]) != it.Leaf || !slices.Equal(acc.Signers, av.Signers) || !acc.TimeChecked {
				t.Fatalf("%s %s: accepted %+v", name, it.DeviceID, acc)
			}
			if acc.Delegation != delegIDs[av.Delegation] {
				t.Fatalf("%s: delegation %q", name, acc.Delegation)
			}
			// The same header for another device's content does not verify.
			q.DeviceID = "dev-9"
			if _, err := Verify(set2, unhex(t, it.Header), q); err == nil {
				t.Fatalf("%s: header verified for another device", name)
			}
		}
		for _, r := range av.Refused {
			it := av.Items[0]
			q := Query{DeviceID: r.DeviceID, FleetID: it.FleetID, Class: av.Class, SubjectClass: it.SubjectClass,
				ContentHash: sha256.Sum256(unhex(t, it.Content)), Now: time.Unix(av.Now, 0), ClockTrusted: true}
			if _, err := Verify(set2, unhex(t, r.Header), q); !errors.Is(err, sentinels[r.Expect]) || sentinels[r.Expect] == nil {
				t.Fatalf("%s under %s: got %v, want %s", name, r.Delegation, err, r.Expect)
			}
		}
	}
}

// TestStatementBytes pins the statement layout independently of the encoder.
func TestStatementBytes(t *testing.T) {
	st := Statement{Org: "o", SetVersion: 1, Class: ClassCommand, Root: make([]byte, 32), Issued: 1, Expires: 2, Nonce: make([]byte, 16)}
	b := mustEncode(t, EncodeStatement, &st)
	want := "a7" + "01" + "616f" + "02" + "01" + "03" + "67636f6d6d616e64" + "04" + "5820" + hex.EncodeToString(make([]byte, 32)) +
		"05" + "01" + "06" + "02" + "07" + "50" + hex.EncodeToString(make([]byte, 16))
	if hex.EncodeToString(b) != want {
		t.Fatalf("statement %x", b)
	}
	if got := ApprovalSignedBytes(b); !bytes.HasPrefix(got, []byte("admiral-approval/v1\n")) || !bytes.Equal(got[20:], b) {
		t.Fatal("signed bytes")
	}
	leaf, _ := Leaf(ClassCommand, "d", "s", [32]byte{})
	want2 := sha256.Sum256(append([]byte("\x00command\x00d\x00s\x00"), make([]byte, 32)...))
	if leaf != want2 {
		t.Fatal("leaf layout")
	}
}
