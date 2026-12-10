package device

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The challenge and its reply stay readable both ways: an old peer ignores
// the new keys and a message without them has the old bytes.
func TestTPMChallengeQuoteKeysAreAdditive(t *testing.T) {
	old, err := cbor.Marshal(TPMChallengeRequest{AKPublic: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(old); got != "a1014101" {
		t.Fatalf("request without QuoteAK: %s", got)
	}
	withClaim, _ := cbor.Marshal(TPMChallengeRequest{AKPublic: []byte{1}, QuoteAK: true, Claim: &TPMClaim{EKPublic: []byte{2}}})
	if got := hex.EncodeToString(withClaim); got != "a301410102f503a1014102" {
		t.Fatalf("request with claim: %s", got)
	}
	withKey, _ := cbor.Marshal(TPMChallengeRequest{AKPublic: []byte{1}, QuoteAK: true})
	if got := hex.EncodeToString(withKey); got != "a201410102f5" {
		t.Fatalf("request with QuoteAK: %s", got)
	}
	type oldRequest struct {
		AKPublic []byte `cbor:"1,keyasint"`
	}
	var o oldRequest
	if err := cbor.Unmarshal(withKey, &o); err != nil || !bytes.Equal(o.AKPublic, []byte{1}) {
		t.Fatalf("an old backend must read the new request: %v %v", o, err)
	}
	resp, _ := cbor.Marshal(TPMChallengeResponse{CredentialBlob: []byte{2}, EncryptedSecret: []byte{3}})
	if got := hex.EncodeToString(resp); got != "a2014102024103" {
		t.Fatalf("reply without a nonce: %s", got)
	}
}

func TestTPMQuoteWire(t *testing.T) {
	raw, err := cbor.Marshal(TPMQuoteRequest{Quoted: []byte{1}, Signature: []byte{2}, EventLog: []byte{3}})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(raw); got != "a3014101024102034103" {
		t.Fatalf("quote request: %s", got)
	}
	out, _ := cbor.Marshal(TPMQuoteResponse{Verdict: AttestVerdictFailed, Reason: AttestReasonLogReplay, ValidUntil: 7})
	var back TPMQuoteResponse
	if err := cbor.Unmarshal(out, &back); err != nil || back.Verdict != "failed" || back.Reason != "log_replay_mismatch" || back.ValidUntil != 7 {
		t.Fatalf("quote reply round trip: %+v %v", back, err)
	}
}

// Every reason has exactly one verdict, no code repeats, and attested has none.
func TestAttestReasonsClosed(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range AttestReasons() {
		if seen[r] {
			t.Fatalf("%s listed twice", r)
		}
		seen[r] = true
		switch AttestVerdictOf(r) {
		case AttestVerdictUnattestable, AttestVerdictCannotVerify, AttestVerdictFailed:
		default:
			t.Fatalf("%s has verdict %q", r, AttestVerdictOf(r))
		}
	}
	if len(seen) != 22 || AttestVerdictOf("") != "" || AttestVerdictOf("new_code") != "" {
		t.Fatalf("%d reasons", len(seen))
	}
}

func TestQuoteRequestAgentLaunchesIsAdditive(t *testing.T) {
	without, _ := cbor.Marshal(TPMQuoteRequest{Quoted: []byte{1}, Signature: []byte{2}})
	if got := hex.EncodeToString(without); got != "a2014101024102" {
		t.Fatalf("request without launches: %s", got)
	}
	with, _ := cbor.Marshal(TPMQuoteRequest{Quoted: []byte{1}, Signature: []byte{2}, AgentLaunches: [][]byte{{3}}})
	if got := hex.EncodeToString(with); got != "a301410102410205814103" {
		t.Fatalf("request with launches: %s", got)
	}
	if TPMQuotePCRs != [...]int{4, 7, 11, 13} {
		t.Fatalf("quote PCRs %v", TPMQuotePCRs)
	}
}
