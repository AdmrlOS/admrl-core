package compose

import (
	"encoding/json"
	"testing"
)

func TestContainerOptions_DisableHostBluetoothJSON(t *testing.T) {
	in := `{"disableHostBluetooth":true,"tty":true}`
	var opts ContainerOptions
	if err := json.Unmarshal([]byte(in), &opts); err != nil {
		t.Fatalf("failed to unmarshal JSON with disableHostBluetooth: %v", err)
	}
	if !opts.DisableHostBluetooth {
		t.Fatalf("expected DisableHostBluetooth to be true, got false")
	}

	out, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("failed to marshal ContainerOptions: %v", err)
	}

	var roundTripped ContainerOptions
	if err := json.Unmarshal(out, &roundTripped); err != nil {
		t.Fatalf("failed to unmarshal marshaled JSON: %v", err)
	}
	if !roundTripped.DisableHostBluetooth {
		t.Fatalf("round-tripped DisableHostBluetooth should be true")
	}
}

func TestContainerOptions_ExposeDBusJSON(t *testing.T) {
	in := `{"exposeDBus":true,"tty":true}`
	var opts ContainerOptions
	if err := json.Unmarshal([]byte(in), &opts); err != nil {
		t.Fatalf("failed to unmarshal JSON with exposeDBus: %v", err)
	}
	if !opts.ExposeDBus {
		t.Fatalf("expected ExposeDBus to be true, got false")
	}

	out, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("failed to marshal ContainerOptions: %v", err)
	}

	var roundTripped ContainerOptions
	if err := json.Unmarshal(out, &roundTripped); err != nil {
		t.Fatalf("failed to unmarshal marshaled JSON: %v", err)
	}
	if !roundTripped.ExposeDBus {
		t.Fatalf("round-tripped ExposeDBus should be true")
	}
}

func TestContainerOptions_DefaultsFalseWhenOmitted(t *testing.T) {
	in := `{"tty":true}`
	var opts ContainerOptions
	if err := json.Unmarshal([]byte(in), &opts); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
	if opts.ExposeDBus {
		t.Fatalf("expected ExposeDBus to default to false, got true")
	}
}
