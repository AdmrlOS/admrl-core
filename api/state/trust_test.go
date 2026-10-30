package state

import (
	"bytes"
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
