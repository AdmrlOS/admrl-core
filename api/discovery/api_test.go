package discovery

import (
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The wire keys are frozen: older backends decode 0-2 and ignore 3.
func TestServiceInfoWireKeys(t *testing.T) {
	b, err := cbor.Marshal(ServiceDiscovery{Services: []ServiceInfo{{Protocol: "tcp", Port: 80, Address: "0.0.0.0", Service: "web"}}})
	if err != nil {
		t.Fatal(err)
	}
	const want = "a10081a400637463700118500267302e302e302e300363776562"
	if got := hex.EncodeToString(b); got != want {
		t.Fatalf("cbor = %s, want %s", got, want)
	}
	var old struct {
		Services []struct {
			Protocol string `cbor:"0,keyasint"`
			Port     int    `cbor:"1,keyasint"`
		} `cbor:"0,keyasint"`
	}
	if err := cbor.Unmarshal(b, &old); err != nil || old.Services[0].Port != 80 {
		t.Fatalf("an older decoder: %+v %v", old, err)
	}
}
