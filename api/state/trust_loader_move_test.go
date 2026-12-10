package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The fleet-driven move fields are LoaderTrust keys 10 to 15: absent when
// unset (a device nobody asked to move reports the same bytes as before),
// ignored by a decoder that predates them, and round-trip.
func TestLoaderTrustMoveFields(t *testing.T) {
	type oldLoader struct {
		HopReady bool   `cbor:"1,keyasint"`
		Digest   string `cbor:"5,keyasint,omitempty"`
		Current  bool   `cbor:"9,keyasint,omitempty"`
	}
	base := LoaderTrust{HopReady: true, Digest: "ab", Current: true}
	was, _ := cbor.Marshal(oldLoader{true, "ab", true})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("report without move fields changed: %x vs %x", now, was)
	}
	full := base
	full.State, full.ReasonCode, full.Attempts = LoaderStateBlocked, LoaderReasonNotBootedAfterHop, 2
	full.LastError, full.RetryAt, full.LoaderBoots = "e", 1700000000, 3
	b, err := cbor.Marshal(&full)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || len(keys) != 9 {
		t.Fatalf("keys %v %v", keys, err)
	}
	for k, want := range map[int]string{
		10: "67626c6f636b6564",                           // "blocked"
		11: "746e6f745f626f6f7465645f61667465725f686f70", // "not_booted_after_hop"
		12: "02", 13: "6165", 14: "1a6553f100", 15: "03",
	} {
		if got := hex.EncodeToString(keys[k]); got != want {
			t.Fatalf("key %d: %s, want %s", k, got, want)
		}
	}
	var old oldLoader
	if err := cbor.Unmarshal(b, &old); err != nil || old != (oldLoader{true, "ab", true}) {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var back LoaderTrust
	if err := cbor.Unmarshal(b, &back); err != nil || back != full {
		t.Fatalf("cbor round trip: %v %+v", err, back)
	}
	j, _ := json.Marshal(&full)
	if string(j) != `{"hopReady":true,"digest":"ab","current":true,"state":"blocked","reasonCode":"not_booted_after_hop","attempts":2,"lastError":"e","retryAt":1700000000,"loaderBoots":3}` {
		t.Fatalf("json %s", j)
	}
	var jb LoaderTrust
	if err := json.Unmarshal(j, &jb); err != nil || jb != full {
		t.Fatalf("json round trip: %v %+v", err, jb)
	}
}

// Reason codes are wire contract: lowercase snake case, unique, bounded.
func TestLoaderReasonsPinned(t *testing.T) {
	re := regexp.MustCompile(`^[a-z][a-z0-9_]{2,39}$`)
	seen := map[string]bool{}
	for _, c := range LoaderReasons() {
		if !re.MatchString(c) || seen[c] {
			t.Fatalf("bad or repeated code %q", c)
		}
		seen[c] = true
	}
	if len(seen) != 24 {
		t.Fatalf("%d codes: a new code needs a reader text in the backend", len(seen))
	}
	if BootReasonBootloaderHop != "bootloader_hop" {
		t.Fatal("boot reason is wire contract")
	}
}
