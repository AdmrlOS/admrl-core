package container

import "testing"

func TestSystemdNeedsWritableRoot(t *testing.T) {
	set := ServiceSet{Services: []Service{{Name: "pre-admiral", Image: "admrl.local/pre-admiral:x-20261105", Systemd: true}}}
	if err := set.Validate(); err != nil {
		t.Fatalf("systemd service refused: %v", err)
	}
	set.Services[0].ReadOnlyRoot = true
	if err := set.Validate(); err == nil {
		t.Fatal("systemd with readOnlyRoot accepted")
	}
	set.Services[0].ReadOnlyRoot = false
	set.Services[0].Init = true
	if err := set.Validate(); err == nil {
		t.Fatal("systemd with init accepted")
	}
}
