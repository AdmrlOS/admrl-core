package updates

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

func TestCryptoPolicyDelivery(t *testing.T) {
	d := CryptoPolicyDelivery{Policy: []byte(`{"schema":"admiral.crypto-policy/v1"}`), Signatures: testSigs}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	b := mustCBOR(t, &d)
	keys := cborKeys(t, b)
	if len(keys) != 2 || keys[1] == nil || keys[2] == nil {
		t.Fatalf("cbor keys %v", keys)
	}
	var got CryptoPolicyDelivery
	if err := cbor.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("cbor round trip: %v", err)
	}
	j := mustJSON(t, &d)
	if want := `{"policy":"eyJzY2hlbWEiOiJhZG1pcmFsLmNyeXB0by1wb2xpY3kvdjEifQ==","signatures":[{"alg":"Ed25519","kid":"k","sig":"AQ=="},{"alg":"ML-DSA-87","kid":"k","sig":"Ag=="}]}`; j != want {
		t.Fatalf("json %s", j)
	}
	got = CryptoPolicyDelivery{}
	if err := json.Unmarshal([]byte(j), &got); err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("json round trip: %v", err)
	}

	big := make([]byte, sigverify.MaxPolicySize)
	for name, c := range map[string]struct {
		d  CryptoPolicyDelivery
		ok bool
	}{
		"policy at the cap":   {CryptoPolicyDelivery{Policy: big, Signatures: testSigs}, true},
		"policy over the cap": {CryptoPolicyDelivery{Policy: append(big, 0), Signatures: testSigs}, false},
		"no policy":           {CryptoPolicyDelivery{Signatures: testSigs}, false},
		"sigs at the cap":     {CryptoPolicyDelivery{Policy: d.Policy, Signatures: make([]sigverify.Sig, sigverify.MaxSigs)}, true},
		"too many sigs":       {CryptoPolicyDelivery{Policy: d.Policy, Signatures: make([]sigverify.Sig, sigverify.MaxSigs+1)}, false},
		"no sigs":             {CryptoPolicyDelivery{Policy: d.Policy}, false},
	} {
		if err := c.d.Validate(); (err == nil) != c.ok || (err != nil && !errors.Is(err, errBadField)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
