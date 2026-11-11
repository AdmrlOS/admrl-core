package metrics

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGPUMetricsRoundTrip(t *testing.T) {
	in := DeviceMetrics{DeviceID: "d1", GPUs: []GPUMetrics{{
		Index: 1, Name: "RTX 4060", TemperatureCelsius: 41.5, PowerWatts: 42,
		PowerLimitWatts: 215, MemoryUsedBytes: 1 << 20, MemoryTotalBytes: 8192 << 20,
		UtilizationPercent: 7,
	}, {Index: 2, Name: "ga10b", MemoryTotalBytes: 16 << 30, Integrated: true}}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out DeviceMetrics
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in.GPUs, out.GPUs) {
		t.Fatalf("%v %+v", err, out.GPUs)
	}
}

func TestDeviceMetricsCBORKeysUnique(t *testing.T) {
	for _, v := range []any{DeviceMetrics{}, GPUMetrics{}} {
		seen := map[string]bool{}
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			k := strings.Split(rt.Field(i).Tag.Get("cbor"), ",")[0]
			if seen[k] {
				t.Fatalf("%s: duplicate cbor key %s", rt.Name(), k)
			}
			seen[k] = true
		}
	}
}
