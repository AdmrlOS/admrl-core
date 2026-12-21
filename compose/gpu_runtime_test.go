package compose

import (
	"reflect"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

func TestGPURuntimeComposeRoundTripAndCarryOver(t *testing.T) {
	spec := &ConfigurationSpec{
		Version:      SpecVersion2,
		DesiredState: DesiredStateRunning,
		Options:      SetOptions{GPURuntime: container.GPURuntimeCUDA},
		Services: map[string]Service{
			"app":    {Image: "nginx:1", GPURuntime: container.GPURuntimeAdmiral},
			"worker": {Image: "busybox:1"},
		},
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// Wire conversion preserves both config-level and per-service values without stamping Requires.
	wire, err := spec.WireSet()
	if err != nil {
		t.Fatalf("WireSet: %v", err)
	}
	if wire.Options == nil || wire.Options.GPURuntime != container.GPURuntimeCUDA {
		t.Fatalf("wire options.GPURuntime = %+v, want cuda", wire.Options)
	}
	for _, svc := range wire.Services {
		if len(svc.Requires) != 0 {
			t.Fatalf("service %q unexpectedly stamped Requires=%v", svc.Name, svc.Requires)
		}
		if svc.Name == "app" && svc.GPURuntime != container.GPURuntimeAdmiral {
			t.Fatalf("wire app GPURuntime = %q, want admrl", svc.GPURuntime)
		}
		if svc.Name == "worker" && svc.GPURuntime != "" {
			t.Fatalf("wire worker GPURuntime = %q, want empty", svc.GPURuntime)
		}
	}

	// Compose export -> import round-trip is identical under Canonical.
	yamlBytes, _, err := SpecToCompose(spec, ComposeExportMeta{Name: "gpu-test", Version: 1})
	if err != nil {
		t.Fatalf("SpecToCompose: %v", err)
	}
	if !strings.Contains(string(yamlBytes), "gpuRuntime: cuda") || !strings.Contains(string(yamlBytes), "gpuRuntime: admrl") {
		t.Fatalf("exported compose missing gpuRuntime:\n%s", string(yamlBytes))
	}
	res := ComposeToSpec(yamlBytes)
	if len(res.Errors) > 0 {
		t.Fatalf("ComposeToSpec errors: %+v", res.Errors)
	}
	if !reflect.DeepEqual(Canonical(spec), Canonical(res.Spec)) {
		t.Fatalf("canonical round-trip mismatch:\nwant: %+v\ngot:  %+v", Canonical(spec), Canonical(res.Spec))
	}

	// Hand-written compose update without x-admrl carries over options.gpuRuntime and service.gpuRuntime.
	plain := []byte("services:\n  app:\n    image: nginx:2\n  worker:\n    image: busybox:2\n")
	upd := ComposeToSpec(plain)
	ApplyComposeCarryOver(upd, spec, 1)
	if len(upd.Errors) > 0 {
		t.Fatalf("ApplyComposeCarryOver errors: %+v", upd.Errors)
	}
	if upd.Spec.Options.GPURuntime != container.GPURuntimeCUDA {
		t.Fatalf("carried options.gpuRuntime = %q, want cuda", upd.Spec.Options.GPURuntime)
	}
	if upd.Spec.Services["app"].GPURuntime != container.GPURuntimeAdmiral {
		t.Fatalf("carried app.gpuRuntime = %q, want admrl", upd.Spec.Services["app"].GPURuntime)
	}

	// Canonical folds options.gpuRuntime="admrl" to "" (default) so zero-options stays clean.
	defSpec := &ConfigurationSpec{
		Version:  SpecVersion2,
		Options:  SetOptions{GPURuntime: container.GPURuntimeAdmiral},
		Services: map[string]Service{"app": {Image: "nginx:1"}},
	}
	if !isZeroOptions(defSpec.Options) {
		t.Fatalf("expected options.gpuRuntime=admrl to canonicalize as zero options")
	}

	// Invalid values rejected.
	bad := []byte("services:\n  app:\n    image: nginx:1\n    x-admrl:\n      gpuRuntime: vulkan\n")
	badRes := ComposeToSpec(bad)
	if len(badRes.Errors) == 0 {
		t.Fatal("expected error for invalid services.app.x-admrl.gpuRuntime")
	}
}
