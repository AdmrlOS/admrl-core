package localmode

import (
	"regexp"
	"testing"
)

func TestLocalDeviceID(t *testing.T) {
	a := LocalDeviceID([]byte("ed"), []byte("ml"))
	if a != LocalDeviceID([]byte("ed"), []byte("ml")) || a == LocalDeviceID([]byte("ed"), []byte("mx")) {
		t.Fatal("not a stable function of the key")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a) || !IsLocalDeviceID(a) {
		t.Fatalf("shape %q", a)
	}
	if IsLocalDeviceID("40a70eb2-bf18-4070-b3c1-9e4e8856f1c9") {
		t.Fatal("a backend v4 id is not local")
	}
}
