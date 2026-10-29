package state

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// oldBoot is Boot as deployed decoders know it, before Firmware existed.
type oldBoot struct {
	ActiveSlot string           `json:"activeSlot,omitempty" cbor:"1,keyasint,omitempty"`
	Cmdline    string           `json:"cmdline,omitempty" cbor:"12,keyasint,omitempty"`
	Rollback   *RollbackTargets `json:"rollback,omitempty" cbor:"13,keyasint,omitempty"`
}

func u32(v uint32) *uint32 { return &v }

func sampleFirmware() *Firmware {
	t0 := time.Date(2026, 10, 29, 1, 2, 3, 0, time.UTC)
	return &Firmware{
		Platform: "tegra",
		ESRT: []ESRTEntry{{FWClass: "bf0d4599-20d4-414e-b2c5-3595b1cda402", FWType: 1,
			FWVersion: 0x270201, LowestSupported: 0x270201, LastAttemptVersion: 0x270201}},
		BootChain:      &BootChain{Current: u32(0), Status: u32(1)},
		CapsuleOnDisk:  func() *bool { b := true; return &b }(),
		LastCapsule:    &CapsuleResult{Variable: "Capsule0000", CapsuleGUID: "6dcbd5ed-e82d-4c44-bda1-7194199ad92a", ProcessedAt: t0},
		L4TRelease:     "39.2.1",
		UEFIVersion:    "39.2.1-gcid-46758480",
		PendingCapsule: &CapsulePending{Name: "TEGRA_BL.Cap", SHA256: "ab", ExpectVersion: 0x270201, ChainBefore: u32(0), StagedAt: t0},
		LastUpdate:     &CapsuleUpdate{Result: "success", ExpectVersion: 0x270201, ChainBefore: u32(0), ChainAfter: u32(1), VerifiedAt: t0},
	}
}

func TestFirmwareRoundTripAndOldDecoder(t *testing.T) {
	// CBOR decodes instants into time.Local; pin it so JSON compares textually.
	oldLocal := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = oldLocal })
	canonical, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	in := Boot{ActiveSlot: "A", Cmdline: "x", Firmware: sampleFirmware()}
	for _, codec := range []struct {
		name      string
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{{"JSON", json.Marshal, json.Unmarshal}, {"CBOR", canonical.Marshal, cbor.Unmarshal}} {
		t.Run(codec.name, func(t *testing.T) {
			wire, err := codec.marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			var got Boot
			if err := codec.unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			gj, _ := json.Marshal(got.Firmware)
			ij, _ := json.Marshal(in.Firmware)
			if string(gj) != string(ij) {
				t.Fatalf("round trip:\n%s\n%s", gj, ij)
			}
			var old oldBoot
			if err := codec.unmarshal(wire, &old); err != nil {
				t.Fatalf("old decoder rejects firmware: %v", err)
			}
			if old.ActiveSlot != "A" || old.Cmdline != "x" {
				t.Fatalf("old decoder lost fields: %+v", old)
			}
			// Unset stays off the wire.
			plain, _ := codec.marshal(Boot{ActiveSlot: "A"})
			if codec.name == "JSON" && strings.Contains(string(plain), "firmware") {
				t.Fatalf("nil Firmware must be omitted: %s", plain)
			}
			if codec.name == "CBOR" {
				var keys map[int]cbor.RawMessage
				if err := cbor.Unmarshal(wire, &keys); err != nil {
					t.Fatal(err)
				}
				if _, ok := keys[14]; !ok {
					t.Fatal("firmware must be CBOR key 14")
				}
				keys = nil
				if err := cbor.Unmarshal(plain, &keys); err != nil {
					t.Fatal(err)
				}
				if _, ok := keys[14]; ok {
					t.Fatal("nil Firmware leaked into CBOR")
				}
			}
		})
	}
}

// Zero values that mean something (chain 0, status 0) must survive both codecs.
func TestFirmwareZeroValuesSurvive(t *testing.T) {
	canonical, _ := cbor.CanonicalEncOptions().EncMode()
	in := &Firmware{BootChain: &BootChain{Current: u32(0)}, ESRT: []ESRTEntry{{FWClass: "g"}}}
	for name, rt := range map[string]func() (*Firmware, error){
		"json": func() (*Firmware, error) {
			b, _ := json.Marshal(in)
			var o Firmware
			return &o, json.Unmarshal(b, &o)
		},
		"cbor": func() (*Firmware, error) {
			b, _ := canonical.Marshal(in)
			var o Firmware
			return &o, cbor.Unmarshal(b, &o)
		},
	} {
		got, err := rt()
		if err != nil {
			t.Fatal(name, err)
		}
		if got.BootChain == nil || got.BootChain.Current == nil || *got.BootChain.Current != 0 || got.BootChain.Next != nil {
			t.Fatalf("%s: chain 0 vs absent lost: %+v", name, got.BootChain)
		}
	}
}
