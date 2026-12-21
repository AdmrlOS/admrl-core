package container

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestEffectiveGPURuntime(t *testing.T) {
	cases := []struct {
		svc, opt, want string
	}{
		{"", "", GPURuntimeAdmiral},
		{"", GPURuntimeAdmiral, GPURuntimeAdmiral},
		{"", GPURuntimeCUDA, GPURuntimeCUDA},
		{GPURuntimeAdmiral, GPURuntimeCUDA, GPURuntimeAdmiral},
		{GPURuntimeCUDA, GPURuntimeAdmiral, GPURuntimeCUDA},
		{GPURuntimeCUDA, "", GPURuntimeCUDA},
		{GPURuntimeAdmiral, "", GPURuntimeAdmiral},
	}
	for _, tc := range cases {
		if got := EffectiveGPURuntime(tc.svc, tc.opt); got != tc.want {
			t.Errorf("EffectiveGPURuntime(%q, %q) = %q, want %q", tc.svc, tc.opt, got, tc.want)
		}
	}
}

func TestGPURuntimeWireCompatAndValidation(t *testing.T) {
	// Legacy zero value encodes identically to old structs without key 13 / key 43.
	type legacyOptions struct {
		ExposeDBus bool `cbor:"11,keyasint,omitempty,omitzero"`
	}
	wantLegacy, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	bOld, err := wantLegacy.Marshal(legacyOptions{ExposeDBus: true})
	if err != nil {
		t.Fatal(err)
	}
	bNew, err := wantLegacy.Marshal(Options{ExposeDBus: true})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bOld, bNew) {
		t.Fatalf("empty GPURuntime changed canonical CBOR: old=%x new=%x", bOld, bNew)
	}

	// Round-trip both CBOR and JSON with explicit values.
	set := ServiceSet{
		Options: &Options{GPURuntime: GPURuntimeCUDA},
		Services: []Service{
			{Name: "app", Image: "img:1", GPURuntime: GPURuntimeAdmiral},
			{Name: "worker", Image: "img:2"},
		},
	}
	if err := set.Validate(); err != nil {
		t.Fatalf("Validate valid set: %v", err)
	}
	rawCBOR, err := wantLegacy.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	var got ServiceSet
	if err := cbor.Unmarshal(rawCBOR, &got); err != nil {
		t.Fatal(err)
	}
	if got.Options == nil || got.Options.GPURuntime != GPURuntimeCUDA {
		t.Fatalf("CBOR options.GPURuntime = %+v, want cuda", got.Options)
	}
	if got.Services[0].GPURuntime != GPURuntimeAdmiral || got.Services[1].GPURuntime != "" {
		t.Fatalf("CBOR services GPURuntime = %q, %q", got.Services[0].GPURuntime, got.Services[1].GPURuntime)
	}

	rawJSON, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	var gotJSON ServiceSet
	if err := json.Unmarshal(rawJSON, &gotJSON); err != nil {
		t.Fatal(err)
	}
	if gotJSON.Options.GPURuntime != GPURuntimeCUDA || gotJSON.Services[0].GPURuntime != GPURuntimeAdmiral {
		t.Fatalf("JSON round-trip mismatch: %+v", gotJSON)
	}

	// Invalid values rejected at both levels.
	badOpt := ServiceSet{
		Options:  &Options{GPURuntime: "rocm"},
		Services: []Service{{Name: "app", Image: "img:1"}},
	}
	if err := badOpt.Validate(); err == nil {
		t.Fatal("expected error for invalid options.gpuRuntime")
	}
	badSvc := ServiceSet{
		Services: []Service{{Name: "app", Image: "img:1", GPURuntime: "none"}},
	}
	if err := badSvc.Validate(); err == nil {
		t.Fatal("expected error for invalid service.gpuRuntime")
	}
}
