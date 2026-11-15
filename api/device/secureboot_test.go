package device

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The PK fields are additive: new CBOR keys, omitted when empty, so old
// decoders and old payloads are unaffected.
func TestSecureBootPKFields(t *testing.T) {
	seen := map[string]string{}
	rt := reflect.TypeOf(SecureBootState{})
	for i := 0; i < rt.NumField(); i++ {
		k := strings.Split(rt.Field(i).Tag.Get("cbor"), ",")[0]
		if prev, ok := seen[k]; ok {
			t.Fatalf("cbor key %s used by %s and %s", k, prev, rt.Field(i).Name)
		}
		seen[k] = rt.Field(i).Name
	}
	if seen["8"] != "PKSubject" || seen["9"] != "PKSHA256" || seen["10"] != "PKOwner" {
		t.Fatal(seen)
	}

	in := SecureBootState{Mode: "custom", Enrolled: []string{"PK"}, Supported: true, Mechanism: SecureBootMechanismUEFI,
		PKSubject: "DO NOT TRUST - AMI Test PK", PKSHA256: strings.Repeat("ab", 32), PKOwner: PKOwnerKnownTestPK}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out SecureBootState
	if err := cbor.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%v %+v", err, out)
	}
	// An old decoder (struct without the fields) still reads the payload.
	type oldState struct {
		Enabled   bool     `cbor:"1,keyasint"`
		SetupMode bool     `cbor:"2,keyasint"`
		Mode      string   `cbor:"3,keyasint,omitempty"`
		Enrolled  []string `cbor:"4,keyasint,omitempty"`
	}
	var old oldState
	if err := cbor.Unmarshal(b, &old); err != nil || old.Mode != "custom" {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	for _, v := range []any{SecureBootState{Enabled: true}} {
		j, _ := json.Marshal(v)
		c, _ := cbor.Marshal(v)
		if strings.Contains(strings.ToLower(string(j)), "pk") {
			t.Fatalf("empty PK fields must be omitted: %s", j)
		}
		var m map[int]any
		_ = cbor.Unmarshal(c, &m)
		for _, k := range []int{8, 9, 10} {
			if _, ok := m[k]; ok {
				t.Fatalf("cbor key %d present when empty", k)
			}
		}
	}
}
