package container

import (
	"reflect"
	"testing"
)

// A WebAssembly module's peripheral grants are host access of the v1
// configuration that carries it, after the legacy uses and in grant order.
func TestHostAccessWasmGrants(t *testing.T) {
	c := Configuration{
		Mounts: []Mount{{Type: "bind", Source: "/dev/ttyACM0", Destination: "/dev/ttyACM0"}},
		Module: &WasmModule{URL: "u", SHA256: "s", Grants: []string{"i2c0:0x40-0x4f", "gpio0:4,5"}},
	}
	want := []HostAccessUse{
		{Kind: HostAccessDevice, Detail: "/dev/ttyACM0", Legacy: true},
		{Kind: HostAccessPeripheral, Detail: "i2c0:0x40-0x4f"},
		{Kind: HostAccessPeripheral, Detail: "gpio0:4,5"},
	}
	got := c.HostAccess()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if got[2].String() != "peripheral gpio0:4,5" {
		t.Errorf("String %q", got[2])
	}
	// A module without grants opens no peripheral.
	if u := (Configuration{Module: &WasmModule{URL: "u"}}).HostAccess(); u != nil {
		t.Errorf("module without grants: %+v", u)
	}
}
