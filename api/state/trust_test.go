package state

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/desired"
)

func trustFixture() *DeviceState {
	t0 := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	ds := healthFixture(false)
	l := desired.EffectiveLists(desired.EffectiveOf(nil), "api.admrl.co", true)
	ds.PolicyLists = &l
	ds.Trust = &Trust{
		HubURLs:           []string{"https://hub.admrl.co"},
		TrustStoreVersion: 7,
		TrustStoreETag:    "\"abc\"",
		EdgeWireTrust:     []TrustKey{{KID: "k1", Scope: "edgewire", FetchedAt: t0}},
	}
	ds.System = &System{PowerMode: "MAXN", PowerModes: []string{"MAXN", "15W"}, Bluetooth: "system"}
	return ds
}

func TestTrustOldDecoderIgnoresNewKeys(t *testing.T) {
	b, err := cbor.Marshal(trustFixture())
	if err != nil {
		t.Fatal(err)
	}
	var old legacyDeviceState
	if err := cbor.Unmarshal(b, &old); err != nil {
		t.Fatalf("old-shape decoder rejected new payload: %v", err)
	}
	if old.DeviceID != "dev-1" {
		t.Fatalf("old fields lost: %+v", old)
	}
	var cur DeviceState
	if err := cbor.Unmarshal(b, &cur); err != nil {
		t.Fatal(err)
	}
	if cur.Trust == nil || cur.Trust.EdgeWireTrust[0].KID != "k1" || cur.PolicyLists == nil || len(cur.PolicyLists.DNSServers) != 4 {
		t.Fatalf("round trip lost fields: %+v", cur)
	}
	if cur.System.PowerModes[1] != "15W" || cur.System.Bluetooth != "system" {
		t.Fatalf("system: %+v", cur.System)
	}
	// An old payload (none of the new keys) decodes with the fields nil.
	ob, _ := cbor.Marshal(healthFixture(false))
	var fromOld DeviceState
	if err := cbor.Unmarshal(ob, &fromOld); err != nil || fromOld.Trust != nil || fromOld.PolicyLists != nil {
		t.Fatalf("old payload: %v %+v", err, fromOld)
	}
}

// CryptoPolicy is CBOR key 5 of Trust, absent when nil, ignored by a decoder
// that predates it, and round-trips in CBOR and JSON.
func TestTrustCryptoPolicy(t *testing.T) {
	type oldTrust struct {
		HubURLs           []string   `cbor:"1,keyasint,omitempty"`
		TrustStoreVersion int64      `cbor:"2,keyasint,omitempty"`
		TrustStoreETag    string     `cbor:"3,keyasint,omitempty"`
		EdgeWireTrust     []TrustKey `cbor:"4,keyasint,omitempty"`
	}
	base := *trustFixture().Trust
	without, _ := cbor.Marshal(&base)
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(without, &keys); err != nil || len(keys) != 4 {
		t.Fatalf("keys without policy: %v %d", err, len(keys))
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte("cryptoPolicy")) {
		t.Fatalf("json without policy: %s", b)
	}
	with := base
	with.CryptoPolicy = &CryptoPolicy{Sequence: 3, RevokedAlgs: []string{"Ed25519"}, RevokedKids: []string{"k0"}}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	keys = nil
	if err := cbor.Unmarshal(b, &keys); err != nil || keys[5] == nil {
		t.Fatalf("key 5 missing: %v", err)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.TrustStoreVersion != 7 {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var got Trust
	if err := cbor.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got.CryptoPolicy, with.CryptoPolicy) || got.TrustStoreVersion != 7 {
		t.Fatalf("cbor round trip: %v %+v", err, got)
	}
	j, _ := json.Marshal(with.CryptoPolicy)
	if string(j) != `{"sequence":3,"revokedAlgs":["Ed25519"],"revokedKids":["k0"]}` {
		t.Fatalf("json %s", j)
	}
	j, _ = json.Marshal(&with)
	got = Trust{}
	if err := json.Unmarshal(j, &got); err != nil || !reflect.DeepEqual(got.CryptoPolicy, with.CryptoPolicy) || got.TrustStoreVersion != 7 {
		t.Fatalf("json round trip: %v %s", err, j)
	}
}

func TestTrustNoChurn(t *testing.T) {
	a, _ := cbor.Marshal(trustFixture())
	b, _ := cbor.Marshal(trustFixture())
	if !bytes.Equal(a, b) {
		t.Fatal("two encodings of unchanged trust/list state differ")
	}
	s := trustFixture()
	s.PolicyLists, s.Trust = nil, nil
	c, _ := cbor.Marshal(s)
	t.Logf("lists+trust add %d bytes CBOR", len(a)-len(c))
}
