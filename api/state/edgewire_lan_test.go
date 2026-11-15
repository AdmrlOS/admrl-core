package state

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func TestEdgeWireLANRoundTrip(t *testing.T) {
	t0 := time.Date(2026, 11, 16, 1, 2, 3, 0, time.UTC)
	ew := sampleEdgeWire()
	ew.Sessions[0].Kind, ew.Sessions[0].CredentialID = "lan", "lc_1"
	ew.LAN = &EdgeWireLANState{Enabled: true, Port: 47740, Advertising: true, CertExpiresAt: &t0,
		IssuerCertExpiresAt: &t0, RevokedHeld: 2, MinNBF: &t0, RevocationSeq: 3, ClockFloor: &t0}
	in := DeviceState{DeviceID: "d1", EdgeWire: ew}
	for name, codec := range map[string][2]func(any) ([]byte, error){
		"json": {json.Marshal, nil}, "cbor": {cbor.Marshal, nil},
	} {
		b, err := codec[0](in)
		if err != nil {
			t.Fatal(err)
		}
		var out DeviceState
		if name == "json" {
			err = json.Unmarshal(b, &out)
		} else {
			err = cbor.Unmarshal(b, &out)
		}
		if err != nil {
			t.Fatal(err)
		}
		utc(out.EdgeWire)
		if !reflect.DeepEqual(in.EdgeWire, out.EdgeWire) {
			t.Fatalf("%s mismatch:\n%+v\n%+v", name, in.EdgeWire.LAN, out.EdgeWire.LAN)
		}
	}
}

// utc normalises decoded times (CBOR decodes into the local zone).
func utc(e *EdgeWire) {
	for i := range e.Sessions {
		e.Sessions[i].StartedAt = e.Sessions[i].StartedAt.UTC()
		if p := e.Sessions[i].PathChangedAt; p != nil {
			u := p.UTC()
			e.Sessions[i].PathChangedAt = &u
		}
	}
	if l := e.LAN; l != nil {
		for _, p := range []**time.Time{&l.CertExpiresAt, &l.IssuerCertExpiresAt, &l.MinNBF, &l.ClockFloor} {
			if *p != nil {
				u := (*p).UTC()
				*p = &u
			}
		}
	}
}

// Agents without LAN state must encode exactly as before.
func TestEdgeWireLANOmitted(t *testing.T) {
	b, err := json.Marshal(sampleEdgeWire())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "lan") || strings.Contains(string(b), "credentialId") {
		t.Fatalf("absent LAN fields must be omitted: %s", b)
	}
	cb, err := cbor.Marshal(sampleEdgeWire())
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(cb, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[4]; ok {
		t.Fatal("cbor key 4 present without LAN state")
	}
}
