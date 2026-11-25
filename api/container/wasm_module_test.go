package container

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestWasmModuleRoundTrip(t *testing.T) {
	in := Configuration{ConfigurationName: "sensor", Version: 3, Module: &WasmModule{
		URL: "https://x/m.aot", SHA256: "ab", Size: 1180, AOTTarget: "soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1",
		KeyID: "k1", Signature: []byte{1, 2}, Grants: []string{"i2c0:0x40-0x4f"}, Restart: "always"}}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Configuration
	if err := cbor.Unmarshal(b, &out); err != nil || out.Module == nil || out.Module.Size != 1180 || out.Module.Grants[0] != "i2c0:0x40-0x4f" {
		t.Fatalf("%v %+v", err, out.Module)
	}
	// Linux configurations are unchanged on the wire.
	plain, _ := cbor.Marshal(Configuration{Image: "nginx"})
	var m map[int]any
	if err := cbor.Unmarshal(plain, &m); err != nil || m[20] != nil {
		t.Fatalf("module key present on a plain configuration: %v", m)
	}
}

func TestWasmModuleStatement(t *testing.T) {
	got := string(WasmModuleStatement("ab", "soc=esp32c2 abi=1", 42))
	want := "admiral-wasm-module/v1\nsha256=ab\ntarget=soc=esp32c2 abi=1\nsize=42\n"
	if got != want {
		t.Fatalf("%q", got)
	}
}
