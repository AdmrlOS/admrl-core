package envelope

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// openCase describes one received message.
type openCase struct {
	env     []byte
	iss     *Issuer
	pol     *sigverify.Policy
	subject string
	device  string
	body    []byte
	request []byte
	now     time.Time
	clockOK bool
	wantErr error // nil: accepted
}

func TestOpen(t *testing.T) {
	k := newKeypair(t, "env-test-1")
	other := newKeypair(t, "env-test-2")
	iss := testIssuer(k)
	push := sealStatement(t, k, pushStatement())
	reply := sealStatement(t, k, replyStatement())
	now := t0.Add(10 * time.Second)

	base := func(mut func(c *openCase)) openCase {
		c := openCase{env: push, iss: iss, subject: "cmd.dev-1.desired", device: "dev-1", body: testBody, now: now, clockOK: true}
		mut(&c)
		return c
	}
	asReply := func(c *openCase) { c.env, c.subject, c.request = reply, "backend.dev-1.desired.pull", testReq }
	withStatement := func(mut func(s *Statement)) []byte {
		s := pushStatement()
		mut(&s)
		return sealStatement(t, k, s)
	}
	envelopeWith := func(mut func(e *Envelope)) []byte {
		e, err := Parse(push)
		if err != nil {
			t.Fatal(err)
		}
		mut(e)
		b, err := cbor.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pushStmt, _ := Parse(push)
	otherIss := testIssuer(other)
	otherIss.KID = k.kid // same kid, other keys

	cases := map[string]openCase{
		"push":                    base(func(c *openCase) {}),
		"reply":                   base(asReply),
		"at the early edge":       base(func(c *openCase) { c.now = t0.Add(-Skew * time.Second) }),
		"at the late edge":        base(func(c *openCase) { c.now = t0.Add((PushLifetime + Skew) * time.Second) }),
		"clock untrusted, late":   base(func(c *openCase) { c.now = t0.Add(time.Hour); c.clockOK = false }),
		"clock untrusted, early":  base(func(c *openCase) { c.now = t0.Add(-time.Hour); c.clockOK = false }),
		"lifetime at the maximum": base(func(c *openCase) { c.env = withStatement(func(s *Statement) { s.Expires = s.IssuedAt + MaxLifetime }) }),
		"empty request": base(func(c *openCase) {
			asReply(c)
			c.env = replyWith(t, k, func(s *Statement) { s.Request = Hash(nil) })
			c.request = []byte{}
		}),

		"no issuer":             base(func(c *openCase) { c.iss = nil; c.wantErr = ErrNoIssuer }),
		"kid of another issuer": base(func(c *openCase) { i := *iss; i.KID = "env-test-9"; c.iss = &i; c.wantErr = ErrKID }),
		"signed by other keys":  base(func(c *openCase) { c.iss = otherIss; c.wantErr = ErrSignature }),
		"Ed25519 signature alone": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures = e.Signatures[:1] })
			c.wantErr = ErrSignature
		}),
		"ML-DSA signature alone": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures = e.Signatures[1:] })
			c.wantErr = ErrSignature
		}),
		"signature altered": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures[1].Sig = flip(e.Signatures[1].Sig) })
			c.wantErr = ErrSignature
		}),
		"statement altered after signing": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) {
				s, _ := ParseStatement(e.Statement)
				s.Nonce = testNonce(9)
				e.Statement, _ = EncodeStatement(s)
			})
			c.wantErr = ErrSignature
		}),
		"signed without the domain": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures = k.sign(t, e.Statement) })
			c.wantErr = ErrSignature
		}),
		"issuer kid revoked":             base(func(c *openCase) { c.pol = revokeKid(k.kid); c.wantErr = ErrSignature }),
		"wrong subject":                  base(func(c *openCase) { c.subject = "cmd.dev-1.updates"; c.wantErr = ErrSubject }),
		"another device's envelope":      base(func(c *openCase) { c.device = "dev-2"; c.wantErr = ErrDevice }),
		"body changed":                   base(func(c *openCase) { c.body = []byte("other body"); c.wantErr = ErrPayload }),
		"reply bound to another req":     base(func(c *openCase) { asReply(c); c.request = []byte("other request"); c.wantErr = ErrRequest }),
		"reply checked as a push":        base(func(c *openCase) { asReply(c); c.request = nil; c.wantErr = ErrRequest }),
		"push checked as a reply":        base(func(c *openCase) { c.request = testReq; c.wantErr = ErrRequest }),
		"before the window":              base(func(c *openCase) { c.now = t0.Add((-Skew - 1) * time.Second); c.wantErr = ErrTime }),
		"after the window":               base(func(c *openCase) { c.now = t0.Add((PushLifetime + Skew + 1) * time.Second); c.wantErr = ErrTime }),
		"lifetime over the maximum":      base(func(c *openCase) { c.env = longLived(t, k); c.wantErr = ErrLifetime }),
		"lifetime over, clock untrusted": base(func(c *openCase) { c.env = longLived(t, k); c.clockOK = false; c.wantErr = ErrLifetime }),
		"expires before issued": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[4] = s[3].(int64) - 1 }))
			c.wantErr = ErrLifetime
		}),
		"not core deterministic": base(func(c *openCase) {
			st := pushStmt.Statement
			// Subject with a one-byte length argument where the short form fits.
			nd := append([]byte{st[0], st[1], 0x78, st[2] - 0x60}, st[3:]...)
			c.env = seal(t, k, nd)
			c.wantErr = ErrMalformed
		}),
		"statement unknown key": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[8] = 1 }))
			c.wantErr = ErrMalformed
		}),
		"statement text key":      base(func(c *openCase) { c.env = seal(t, k, textKeyed(t)); c.wantErr = ErrMalformed }),
		"statement duplicate key": base(func(c *openCase) { c.env = seal(t, k, dupKey(pushStmt.Statement)); c.wantErr = ErrMalformed }),
		"statement trailing byte": base(func(c *openCase) {
			c.env = seal(t, k, append(bytes.Clone(pushStmt.Statement), 0))
			c.wantErr = ErrMalformed
		}),
		"nonce 15 bytes": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[5] = make([]byte, 15) }))
			c.wantErr = ErrMalformed
		}),
		"nonce missing": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { delete(s, 5) }))
			c.wantErr = ErrMalformed
		}),
		"payload 31 bytes": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[6] = make([]byte, 31) }))
			c.wantErr = ErrMalformed
		}),
		"request 33 bytes": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[7] = make([]byte, 33) }))
			c.wantErr = ErrMalformed
		}),
		"request empty bstr": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[7] = []byte{} }))
			c.wantErr = ErrMalformed
		}),
		"subject with a space": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[1] = "cmd dev" }))
			c.wantErr = ErrMalformed
		}),
		"empty device id": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[2] = "" }))
			c.wantErr = ErrMalformed
		}),
		"negative time": base(func(c *openCase) {
			c.env = seal(t, k, rawStatement(t, func(s map[int]any) { s[3], s[4] = int64(-5), int64(-1) }))
			c.wantErr = ErrMalformed
		}),
		"envelope unknown key":   base(func(c *openCase) { c.env = withKey(t, push, 4); c.wantErr = ErrMalformed }),
		"envelope trailing byte": base(func(c *openCase) { c.env = append(bytes.Clone(push), 0); c.wantErr = ErrMalformed }),
		"envelope no signatures": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures = nil })
			c.wantErr = ErrMalformed
		}),
		"envelope 17 signatures": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures = make([]sigverify.Sig, sigverify.MaxSigs+1) })
			c.wantErr = ErrMalformed
		}),
		"envelope too large": base(func(c *openCase) {
			c.env = envelopeWith(func(e *Envelope) { e.Signatures[0].Sig = make([]byte, MaxEnvelopeSize) })
			c.wantErr = ErrMalformed
		}),
		"envelope empty": base(func(c *openCase) { c.env = nil; c.wantErr = ErrMalformed }),
	}
	for name, c := range cases {
		st, err := Open(c.env, c.iss, c.pol, c.subject, c.device, c.body, c.request, c.now, c.clockOK)
		if c.wantErr == nil {
			if err != nil || st == nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, c.wantErr) || st != nil {
			t.Errorf("%s: got %v, want %v", name, err, c.wantErr)
		}
		// Exactly one sentinel per failure.
		n := 0
		for _, e := range []error{ErrNoIssuer, ErrMalformed, ErrKID, ErrSignature, ErrSubject, ErrDevice, ErrPayload, ErrRequest, ErrLifetime, ErrTime, ErrReplay} {
			if errors.Is(err, e) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %v matches %d sentinels", name, err, n)
		}
	}
}

func flip(b []byte) []byte {
	b = bytes.Clone(b)
	b[7] ^= 1
	return b
}

func revokeKid(kid string) *sigverify.Policy {
	p := sigverify.DefaultPolicy()
	p.Sequence = 1
	p.Revoked.Kids = []string{kid}
	return p
}

func replyWith(t *testing.T, k *keypair, mut func(s *Statement)) []byte {
	s := replyStatement()
	mut(&s)
	return sealStatement(t, k, s)
}

// longLived is a statement with a lifetime one second over MaxLifetime;
// EncodeStatement refuses it, so it is encoded by hand.
func longLived(t *testing.T, k *keypair) []byte {
	return seal(t, k, rawStatement(t, func(s map[int]any) { s[4] = s[3].(int64) + MaxLifetime + 1 }))
}

// rawStatement is the push statement as a map, changed by mut, encoded core
// deterministic.
func rawStatement(t *testing.T, mut func(s map[int]any)) []byte {
	p := pushStatement()
	s := map[int]any{1: p.Subject, 2: p.DeviceID, 3: p.IssuedAt, 4: p.Expires, 5: p.Nonce, 6: p.Payload}
	mut(s)
	b, err := encMode.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func textKeyed(t *testing.T) []byte {
	p := pushStatement()
	b, err := encMode.Marshal(map[string]any{"1": p.Subject, "2": p.DeviceID, "3": p.IssuedAt, "4": p.Expires, "5": p.Nonce, "6": p.Payload})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// dupKey adds a second key 1 to a map of fewer than 23 pairs.
func dupKey(m []byte) []byte {
	out := append([]byte{m[0] + 1}, m[1:]...)
	return append(out, 0x01, 0x61, 'x')
}

// withKey adds integer key k (null value) to a map of fewer than 23 pairs.
func withKey(t *testing.T, m []byte, k byte) []byte {
	if m[0] < 0xa0 || m[0] >= 0xb7 {
		t.Fatalf("not a small map: %x", m[0])
	}
	out := append([]byte{m[0] + 1}, m[1:]...)
	return append(out, k, 0xf6)
}
