package device

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGPUDriverCUDARoundTrip(t *testing.T) {
	in := GPU{Model: "RTX 4060", Vendor: "NVIDIA", DriverVersion: "615.78.08", CUDAVersion: "13.4"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"driverVersion":"615.78.08"`) || !strings.Contains(string(b), `"cudaVersion":"13.4"`) {
		t.Fatal(string(b))
	}
	var out GPU
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%v %+v", err, out)
	}
	b, _ = json.Marshal(GPU{})
	if strings.Contains(string(b), "Version") {
		t.Fatal(string(b))
	}
}

func TestGPUCBORKeysUnique(t *testing.T) {
	seen := map[string]string{}
	rt := reflect.TypeOf(GPU{})
	for i := 0; i < rt.NumField(); i++ {
		k := strings.Split(rt.Field(i).Tag.Get("cbor"), ",")[0]
		if prev, ok := seen[k]; ok {
			t.Fatalf("cbor key %s used by %s and %s", k, prev, rt.Field(i).Name)
		}
		seen[k] = rt.Field(i).Name
	}
	if seen["7"] != "DriverVersion" || seen["8"] != "CUDAVersion" {
		t.Fatal(seen)
	}
}
