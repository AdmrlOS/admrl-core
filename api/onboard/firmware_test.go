package onboard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestL4TFromESRT(t *testing.T) {
	a, b, c := L4TFromESRT(0x270201)
	if a != 39 || b != 2 || c != 1 || L4TString(0x270201) != "39.2.1" || L4TString(2556417) != "39.2.1" {
		t.Fatalf("0x270201 -> %d.%d.%d %s", a, b, c, L4TString(0x270201))
	}
	for rel, want := range map[string]bool{"39.2.1": true, "39.2": true, "39.2.0": true, "39.3.0": false, "36.2.1": false, "39": false, "": false, "x.y": false} {
		if got := L4TCompatible(0x270201, rel); got != want {
			t.Errorf("L4TCompatible(39.2.1, %q) = %v", rel, got)
		}
	}
}

func TestKitFirmware(t *testing.T) {
	k := fixtureKit()
	b, _ := json.Marshal(k)
	if strings.Contains(string(b), "firmware") {
		t.Fatal("nil Firmware must be omitted so x86 kits stay byte-identical")
	}
	k.Arch = "arm64"
	k.Firmware = &Firmware{Platform: PlatformTegra234, L4TRelease: "39.2.1", ESRTVersion: 0x270201}
	if err := k.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(k)
	var back Kit
	if err := json.Unmarshal(b, &back); err != nil || back.Firmware == nil || *back.Firmware != *k.Firmware {
		t.Fatalf("round trip: %v %+v", err, back.Firmware)
	}
	if !strings.Contains(string(b), `"firmware":{"platform":"tegra234","l4tRelease":"39.2.1","esrtVersion":2556417}`) {
		t.Fatalf("wire shape: %s", b)
	}
}
