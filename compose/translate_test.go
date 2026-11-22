package compose

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTranslate_ValidFileYieldsSpecAndWireSet(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("testdata", "compose", "web_db", "input.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	res, set, err := Translate(src, ComposeImportOptions{})
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if !res.OK() || res.Spec == nil || set == nil {
		t.Fatalf("want ok result with spec and set, got errors %v", res.Errors)
	}
	// Same translation as the cloud import.
	cloud := ComposeToSpecWith(src, ComposeImportOptions{})
	if !reflect.DeepEqual(res.Warnings, cloud.Warnings) {
		t.Fatalf("warnings differ from ComposeToSpecWith:\n%v\n%v", res.Warnings, cloud.Warnings)
	}
	want, err := cloud.Spec.WireSet()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set, want) {
		t.Fatalf("set differs from Spec.WireSet()")
	}
	names := map[string]bool{}
	for _, s := range set.Services {
		names[s.Name] = true
	}
	for _, n := range []string{"web", "db", "cache"} {
		if !names[n] {
			t.Fatalf("service %q missing from set: %v", n, names)
		}
	}
}

func TestTranslate_ErrorsReturnNoSet(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("testdata", "compose", "build_with_image", "input.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	res, set, err := Translate(src, ComposeImportOptions{})
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if res == nil || res.OK() || len(res.Errors) == 0 {
		t.Fatalf("want errors, got %+v", res)
	}
	if res.Spec != nil || set != nil {
		t.Fatalf("want nil spec and set on errors")
	}
}

func TestTranslate_EmptyFile(t *testing.T) {
	res, set, err := Translate(nil, ComposeImportOptions{})
	if err != nil || set != nil || res == nil || res.OK() {
		t.Fatalf("empty file: res=%+v set=%v err=%v", res, set, err)
	}
}
