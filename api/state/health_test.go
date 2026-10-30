package state

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/services"
)

func ptr[T any](v T) *T { return &v }

// healthFixture is a typical device: all sections present, no panic record
// unless withPanic.
func healthFixture(withPanic bool) *DeviceState {
	t0 := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	ds := &DeviceState{
		SchemaVersion: SchemaVersion,
		DeviceID:      "dev-1",
		Boot:          &Boot{ActiveSlot: "A"},
		Services: &ServicesSummary{
			Counts:    services.Summary{Total: 18, Stable: 16, Starting: 0, Stopped: 1, Unavailable: 1},
			Unhealthy: []ServiceIssue{{Name: "dnsmasq", Health: services.HealthFlapping, RecentCrashes: 4}},
		},
		Hardware: &HardwareSummary{
			Product: "Intel NUC12WSHi5", CPU: "12th Gen Intel(R) Core(TM) i5-1240P", CPUs: 1, Cores: 12, Threads: 16,
			MemoryBytes: 16 << 30, GPUs: 1,
			Disks: []DiskHealth{{Name: "nvme0n1", Media: "nvme", Model: "Samsung SSD 980 500GB", SizeBytes: 500107862016, SmartPassed: ptr(true), WearPercent: ptr(int64(3))}},
		},
		Security: &device.SecurityPosture{
			TPM:        &device.TPMState{Present: true, Usable: true, Kind: device.TPMKindFirmware, Interface: device.TPMInterfaceCRB, Manufacturer: "INTC", FirmwareVersion: "600.18", SpecVersion: "2.0"},
			Encryption: &device.EncryptionState{Enabled: true, Scheme: "luks2", Cipher: "aes-xts-plain64", KeyProtector: device.KeyProtectorTPM, SealedPCRs: []int{7, 11}},
		},
		Integrity: &Integrity{
			Active:   &ScrubResult{Status: IntegrityOK, LastRun: t0, LastOK: t0},
			Inactive: &ScrubResult{Status: IntegrityOK, LastRun: t0, LastOK: t0},
			ESP:      &ScrubResult{Status: IntegrityOK, LastRun: t0, LastOK: t0},
		},
		Init: &InitHealth{Running: "admrl-amd64-v1.42.0", Attempts: []InitAttempt{{Binary: "admrl-amd64-v1.42.0", Count: 1}}},
		Certs: []CertExpiry{
			{Name: "Admiral Control Root CA", NotAfter: time.Date(2036, 3, 1, 0, 0, 0, 0, time.UTC)},
			{Name: "Admiral Control Root CA 2", NotAfter: time.Date(2041, 3, 1, 0, 0, 0, 0, time.UTC)},
			{Name: "ISRG Root X1", NotAfter: time.Date(2035, 6, 4, 11, 4, 38, 0, time.UTC)},
		},
	}
	ds.Boot.RollbackHistory = []RollbackEvent{
		{At: t0, Kind: RollbackTrial, From: "2.4.1", Reason: "rootfs 2.4.1 did not confirm healthy; the bootloader rolled back"},
		{At: t0.Add(-72 * time.Hour), Kind: RollbackManual, From: "2.4.0", To: "2.3.9", Reason: "manual rollback of rootfs from 2.4.0 to 2.3.9"},
	}
	if withPanic {
		ds.Panic = &PanicRecord{Backend: "ramoops", Source: PanicSourcePstore, Time: t0,
			Summary: "Panic#1 Part1\n<4>[  812.123] Kernel panic - not syncing: Fatal exception\n<4>[  812.124] CPU: 2 PID: 1 Comm: swapper/0"}
	}
	return ds
}

// legacyDeviceState is DeviceState and Boot as they were before the health
// sections: the shape an old backend or agent decodes with.
type legacyBoot struct {
	ActiveSlot string `cbor:"1,keyasint,omitempty"`
}
type legacyDeviceState struct {
	SchemaVersion int         `cbor:"1,keyasint,omitempty"`
	DeviceID      string      `cbor:"2,keyasint,omitempty"`
	Boot          *legacyBoot `cbor:"10,keyasint,omitempty"`
}

func TestHealthOldDecoderIgnoresNewKeys(t *testing.T) {
	b, err := cbor.Marshal(healthFixture(true))
	if err != nil {
		t.Fatal(err)
	}
	var old legacyDeviceState
	if err := cbor.Unmarshal(b, &old); err != nil {
		t.Fatalf("old-shape decoder rejected new payload: %v", err)
	}
	if old.DeviceID != "dev-1" || old.Boot == nil || old.Boot.ActiveSlot != "A" {
		t.Fatalf("old fields lost: %+v", old)
	}
	// The default decoder mode used by admrl-core codecs (DecOptions{}) must
	// not reject unknown keys either, including into the full current type.
	dm, err := cbor.DecOptions{}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	var cur DeviceState
	if err := dm.Unmarshal(b, &cur); err != nil {
		t.Fatal(err)
	}
	if cur.Services == nil || cur.Panic == nil || len(cur.Boot.RollbackHistory) != 2 {
		t.Fatalf("round trip lost fields: %+v", cur)
	}
}

func TestHealthDeterministicAndSmall(t *testing.T) {
	base := healthFixture(false)
	a, _ := cbor.Marshal(base)
	b, _ := cbor.Marshal(healthFixture(false))
	if !bytes.Equal(a, b) {
		t.Fatal("two encodings of an unchanged state differ")
	}
	stripped := healthFixture(false)
	stripped.Services, stripped.Hardware, stripped.Security, stripped.Integrity, stripped.Init, stripped.Certs, stripped.Panic = nil, nil, nil, nil, nil, nil, nil
	stripped.Boot.RollbackHistory = nil
	s, _ := cbor.Marshal(stripped)
	if delta := len(a) - len(s); delta >= 4096 {
		t.Fatalf("added %d bytes, want < 4096", delta)
	} else {
		t.Logf("typical device: +%d bytes CBOR", delta)
	}
	p, _ := cbor.Marshal(healthFixture(true))
	t.Logf("with panic record: +%d bytes CBOR", len(p)-len(s))
}

func TestHealthJSONSample(t *testing.T) {
	j, err := json.MarshalIndent(healthFixture(true), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + string(j))
}

func TestRequestSectionsAcceptNewNames(t *testing.T) {
	b, _ := cbor.Marshal(Request{Sections: []string{"services", "hardware", "security", "integrity", "init", "certs", "panic"}})
	var r Request
	if err := cbor.Unmarshal(b, &r); err != nil || len(r.Sections) != 7 {
		t.Fatalf("%v %v", err, r)
	}
}
