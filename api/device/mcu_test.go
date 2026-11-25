package device

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestMCUInfoRoundTrip(t *testing.T) {
	in := Specification{MCU: &MCUInfo{SoC: "esp32c2", AOTTarget: "soc=esp32c2 abi=1", FirmwareVersion: "1.2.0",
		ModuleSlotBytes: 393216, BLE: true, Buses: []MCUBus{{Name: "i2c0", Kind: "i2c"}}}}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Specification
	if err := cbor.Unmarshal(b, &out); err != nil || out.MCU == nil || out.MCU.SoC != "esp32c2" || !out.MCU.BLE || out.MCU.Buses[0].Kind != "i2c" {
		t.Fatalf("%v %+v", err, out.MCU)
	}
	var m map[int]any
	plain, _ := cbor.Marshal(Specification{BootSlot: "A"})
	if err := cbor.Unmarshal(plain, &m); err != nil || m[22] != nil {
		t.Fatalf("mcu key present on a Linux spec: %v", m)
	}
}
