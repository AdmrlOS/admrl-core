package events

import "testing"

func TestWorkloadSetEvents(t *testing.T) {
	if WorkloadSetReady != "WorkloadSetReady" || WorkloadSetDegraded != "WorkloadSetDegraded" {
		t.Fatalf("event names changed: %q %q", WorkloadSetReady, WorkloadSetDegraded)
	}
}

func TestDeviceEventsGobRoundTrip(t *testing.T) {
	in := &DeviceEvents{Source: "container", Events: []TelemetryEventData{{Event: WorkloadSetDegraded, Data: []string{"default", "db"}}}}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeDeviceEvents(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Source != "container" || len(out.Events) != 1 || out.Events[0].Event != WorkloadSetDegraded || len(out.Events[0].Data) != 2 {
		t.Fatalf("round trip: %+v", out)
	}
	if _, err := DecodeDeviceEvents([]byte("not gob")); err == nil {
		t.Fatal("want decode error")
	}
}
