package orgcontrol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// tSignedGrant is the open request as the platform encodes it today.
type tSignedGrant struct {
	KID      string `cbor:"kid"`
	Grant    []byte `cbor:"grant"`
	SigEd    []byte `cbor:"sig_ed25519"`
	SigMLDSA []byte `cbor:"sig_mldsa65"`
}

func openRequest(t testing.TB, grant []byte) []byte {
	t.Helper()
	b, err := encMode.Marshal(tSignedGrant{KID: "iss-1", Grant: grant, SigEd: []byte{1, 2}, SigMLDSA: []byte{3, 4}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSessionSubjectClass(t *testing.T) {
	if s, err := SessionSubjectClass("workload-forward"); err != nil || s != "ew.workload-forward" {
		t.Fatalf("%q %v", s, err)
	}
	for _, a := range []string{"", "admin ssh", "a\x00b", strings.Repeat("a", MaxSubjectClass-2)} {
		if _, err := SessionSubjectClass(a); !errors.Is(err, ErrQuery) {
			t.Errorf("%q: %v", a, err)
		}
	}
	if s, err := SessionSubjectClass(strings.Repeat("a", MaxSubjectClass-3)); err != nil || len(s) != MaxSubjectClass {
		t.Fatalf("longest: %v", err)
	}
}

// Attach then split gives back the open request byte for byte, the header
// and the grant; an old strict decoder refuses the request with the field
// (so a sender gates it on support) and takes the split one.
func TestSessionOpenRoundTrip(t *testing.T) {
	grant := []byte("signed grant bytes")
	open := openRequest(t, grant)
	hdr := []byte{0xa1, 0x01, 0x41, 0x00}
	with, err := AttachSessionApproval(open, hdr)
	if err != nil {
		t.Fatal(err)
	}
	gotOpen, gotHdr, gotGrant, err := SplitSessionOpen(with)
	if err != nil || !bytes.Equal(gotOpen, open) || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotGrant, grant) {
		t.Fatalf("split: %x %x %x %v", gotOpen, gotHdr, gotGrant, err)
	}
	if SessionContent(gotGrant) != SessionContent(grant) {
		t.Fatal("content")
	}
	// Without the field: the request itself.
	gotOpen, gotHdr, gotGrant, err = SplitSessionOpen(open)
	if err != nil || &gotOpen[0] != &open[0] || gotHdr != nil || !bytes.Equal(gotGrant, grant) {
		t.Fatalf("split without approval: %v", err)
	}
	strict, _ := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField}.DecMode()
	var sg tSignedGrant
	if err := strict.Unmarshal(with, &sg); err == nil {
		t.Fatal("a strict decoder took the unknown key")
	}
	if err := strict.Unmarshal(gotOpen, &sg); err != nil || !bytes.Equal(sg.Grant, grant) {
		t.Fatalf("split request: %v", err)
	}
	// A lenient decoder (ignores unknown keys) reads the grant from either.
	sg = tSignedGrant{}
	if err := cbor.Unmarshal(with, &sg); err != nil || sg.KID != "iss-1" {
		t.Fatalf("lenient: %v", err)
	}
}

// The bounds hold together: the largest grant part with the largest header
// fits, one byte more of either does not.
func TestSessionOpenBounds(t *testing.T) {
	base := len(openRequest(t, nil))
	// The grant's byte string head grows from 1 to 3 bytes at this size.
	grant := make([]byte, MaxSessionGrantSize-base-2)
	open := openRequest(t, grant)
	if len(open) != MaxSessionGrantSize {
		t.Fatalf("open request of %d bytes", len(open))
	}
	hdr := make([]byte, MaxHeaderSize)
	with, err := AttachSessionApproval(open, hdr)
	if err != nil || len(with) > MaxSessionOpenSize {
		t.Fatalf("largest: %d %v", len(with), err)
	}
	if _, _, _, err := SplitSessionOpen(with); err != nil {
		t.Fatal(err)
	}
	if _, err := AttachSessionApproval(openRequest(t, append(grant, 0)), hdr[:1]); !errors.Is(err, ErrMalformed) {
		t.Fatalf("grant part too large: %v", err)
	}
	if _, err := AttachSessionApproval(open, append(hdr, 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("header too large: %v", err)
	}
	// Split refuses a grant part over its bound even under the total bound.
	m := map[string]any{"kid": "k", "grant": make([]byte, MaxSessionGrantSize), ApprovalField: []byte{1}}
	b, _ := encMode.Marshal(m)
	if _, _, _, err := SplitSessionOpen(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("grant part over its bound: %v", err)
	}
	b, _ = encMode.Marshal(map[string]any{"grant": make([]byte, MaxSessionGrantSize)})
	if _, _, _, err := SplitSessionOpen(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("request without approval over its bound: %v", err)
	}
}

func TestSessionOpenRefuses(t *testing.T) {
	open := openRequest(t, []byte("g"))
	enc := func(v any) []byte {
		b, err := encMode.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, b := range map[string][]byte{
		"empty":             nil,
		"too large":         make([]byte, MaxSessionOpenSize+1),
		"not a map":         {0x81, 0x01},
		"null":              {0xf6},
		"int key":           {0xa1, 0x01, 0x01},
		"duplicate key":     {0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02},
		"indefinite":        {0xbf, 0x61, 0x61, 0x01, 0xff},
		"tag":               {0xa1, 0x61, 0x61, 0xc1, 0x01},
		"trailing":          append(bytes.Clone(open), 0),
		"no grant":          enc(map[string]any{"kid": "k"}),
		"grant text":        enc(map[string]any{"grant": "g"}),
		"grant empty":       enc(map[string]any{"grant": []byte{}}),
		"approval text":     enc(map[string]any{"grant": []byte("g"), ApprovalField: "h"}),
		"approval empty":    enc(map[string]any{"grant": []byte("g"), ApprovalField: []byte{}}),
		"approval too long": enc(map[string]any{"grant": []byte("g"), ApprovalField: make([]byte, MaxHeaderSize+1)}),
	} {
		if _, _, _, err := SplitSessionOpen(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("split %s: %v", name, err)
		}
	}
	with, err := AttachSessionApproval(open, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ open, hdr []byte }{
		"twice":        {with, []byte{1}},
		"empty header": {open, nil},
		"not a map":    {[]byte{0x01}, []byte{1}},
		"empty open":   {nil, []byte{1}},
	} {
		if _, err := AttachSessionApproval(c.open, c.hdr); !errors.Is(err, ErrMalformed) {
			t.Errorf("attach %s: %v", name, err)
		}
	}
}

// A session approval verifies for the grant it names, under the grant's
// subject class, and its replay key is (statement, leaf).
func TestSessionApprovalVerifies(t *testing.T) {
	f := newFixture(t)
	grant := []byte("grant for dev-1")
	subject, err := SessionSubjectClass("admin-ssh")
	if err != nil {
		t.Fatal(err)
	}
	items := []item{{device: "dev-1", fleet: "fleet-a", subject: subject, content: grant}}
	hdr := approve(t, statement(ClassSession, issued), items, nil, "alice", "bob", "dave")[0]
	req, err := AttachSessionApproval(openRequest(t, grant), hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, gotHdr, gotGrant, err := SplitSessionOpen(req)
	if err != nil {
		t.Fatal(err)
	}
	q := Query{DeviceID: "dev-1", FleetID: "fleet-a", Class: ClassSession, SubjectClass: subject, ContentHash: SessionContent(gotGrant), Now: issued.Add(time.Minute), ClockTrusted: true}
	acc, err := Verify(f.set, gotHdr, q)
	if err != nil || acc.Leaf != items[0].leaf(t, ClassSession) {
		t.Fatalf("verify: %v", err)
	}
	q.SubjectClass = "ew.workload-forward"
	if _, err := Verify(f.set, gotHdr, q); !errors.Is(err, ErrProof) {
		t.Fatalf("other application: %v", err)
	}
	q.SubjectClass, q.ContentHash = subject, SessionContent([]byte("another grant"))
	if _, err := Verify(f.set, gotHdr, q); !errors.Is(err, ErrProof) {
		t.Fatalf("other grant: %v", err)
	}
}

func (it item) leaf(t *testing.T, class string) [32]byte {
	t.Helper()
	l, err := Leaf(class, it.device, it.subject, SessionContent(it.content))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type sessionVector struct {
	Description string `json:"description"`
	Field       string `json:"field"`
	Subject     string `json:"subject_class"`
	Open        string `json:"open_hex"`
	Approval    string `json:"approval_hex"`
	WithField   string `json:"with_approval_hex"`
	Content     string `json:"content_hex"`
}

// Frozen carrier layout: the open request today, the same with the
// approval, and the content of its grant.
func TestSessionGolden(t *testing.T) {
	grant := []byte("grant")
	open := openRequest(t, grant)
	hdr := []byte{0xa1, 0x01, 0x41, 0x00}
	with, err := AttachSessionApproval(open, hdr)
	if err != nil {
		t.Fatal(err)
	}
	c := SessionContent(grant)
	subject, _ := SessionSubjectClass("workload-forward")
	golden(t, "session-open.json", sessionVector{
		Description: "open request {kid, grant, sig_ed25519, sig_mldsa65} as core deterministic CBOR, then with " + ApprovalField + " (a placeholder header); content is sha256(grant)",
		Field:       ApprovalField, Subject: subject, Open: hex.EncodeToString(open), Approval: hex.EncodeToString(hdr), WithField: hex.EncodeToString(with), Content: hex.EncodeToString(c[:]),
	})
	var v sessionVector
	readVec(t, "session-open.json", &v)
	gotOpen, gotHdr, gotGrant, err := SplitSessionOpen(unhex(t, v.WithField))
	if err != nil || hex.EncodeToString(gotOpen) != v.Open || hex.EncodeToString(gotHdr) != v.Approval || SessionContent(gotGrant) != c {
		t.Fatalf("stored vector does not split: %v", err)
	}
}

func FuzzSplitSessionOpen(f *testing.F) {
	open := openRequest(f, []byte("g"))
	with, err := AttachSessionApproval(open, []byte{1, 2, 3})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(open)
	f.Add(with)
	f.Add([]byte{0xa1, 0x65, 'g', 'r', 'a', 'n', 't', 0x41, 0x00})
	f.Fuzz(func(t *testing.T, in []byte) {
		open, hdr, grant, err := SplitSessionOpen(in)
		if err != nil {
			return
		}
		if len(grant) == 0 || len(open) > MaxSessionGrantSize {
			t.Fatal("bounds")
		}
		if hdr == nil {
			return
		}
		again, err := AttachSessionApproval(open, hdr)
		if err != nil {
			t.Fatalf("split request does not take its approval back: %v", err)
		}
		o2, h2, g2, err := SplitSessionOpen(again)
		if err != nil || !bytes.Equal(o2, open) || !bytes.Equal(h2, hdr) || !bytes.Equal(g2, grant) {
			t.Fatalf("round trip: %v", err)
		}
	})
}
