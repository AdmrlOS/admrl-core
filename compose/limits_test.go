package compose

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// refusedFast asserts the import is refused, quickly, with an error that
// mentions want.
func refusedFast(t *testing.T, name string, src []byte, want string) {
	t.Helper()
	start := time.Now()
	res := ComposeToSpec(src)
	took := time.Since(start)
	if res.OK() {
		t.Fatalf("%s: accepted", name)
	}
	msgs := make([]string, 0, len(res.Errors))
	for _, e := range res.Errors {
		msgs = append(msgs, e.Message)
	}
	if !strings.Contains(strings.Join(msgs, "; "), want) {
		t.Fatalf("%s: errors %v, want one mentioning %q", name, msgs, want)
	}
	// Generous for -race on a loaded runner; the unbounded parse took
	// tens of seconds (TopoOrder and per-service mapping over 50k nodes).
	if took > 3*time.Second {
		t.Fatalf("%s: refusal took %s", name, took)
	}
}

// #4: 50,000 tiny services (well under the 1 MiB body cap) are refused
// by count before any per-service work or TopoOrder.
func TestComposeLimits_ManyServices(t *testing.T) {
	var b strings.Builder
	b.WriteString("services: {")
	for i := 0; i < 50000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "s%d: {image: a}", i)
	}
	b.WriteString("}\n")
	if b.Len() >= 1<<20 {
		t.Fatalf("payload %d bytes is over the body cap", b.Len())
	}
	refusedFast(t, "50k services", []byte(b.String()), "exceeds the limit of 100")
	b.Reset()
	b.WriteString("services:\n")
	for i := 0; i <= MaxSetServices; i++ {
		fmt.Fprintf(&b, "  s%d: {image: registry.example.invalid/a:1}\n", i)
	}
	refusedFast(t, "101 services", []byte(b.String()), "101 services exceeds the limit of 100")
}

// #4: merge keys and aliases are counted at their expanded size: a chain
// of anchors each merging the previous ones (billion-laughs shape) and a
// mapping that merges more than MaxMapKeys keys are refused before the
// decode expands them.
func TestComposeLimits_MergeKeysAndAliases(t *testing.T) {
	var b strings.Builder
	b.WriteString("x-base: &l0 {")
	for i := 0; i < 900; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "k%d: v", i)
	}
	b.WriteString("}\n")
	b.WriteString("x-more: &l1 {")
	for i := 0; i < 900; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "m%d: v", i)
	}
	b.WriteString("}\n")
	b.WriteString("services:\n  app:\n    image: a\n    environment:\n      <<: [*l0, *l1]\n")
	refusedFast(t, "merged keys", []byte(b.String()), "merge keys included")

	b.Reset()
	b.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 9; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "*a%d", i-1)
		}
		b.WriteString("]\n")
	}
	b.WriteString("services:\n  app: {image: a}\n")
	refusedFast(t, "alias expansion", []byte(b.String()), "YAML nodes")

	b.Reset()
	b.WriteString("x-m0: &m0\n  a: 1\n")
	for i := 1; i < 20; i++ {
		fmt.Fprintf(&b, "x-m%d: &m%d\n  <<: *m%d\n  b%d: 1\n", i, i, i-1, i)
	}
	b.WriteString("services:\n  app: {image: a}\n")
	if res := ComposeToSpec([]byte(b.String())); !res.OK() {
		// A deep but small merge chain is fine (it is not a size attack);
		// only the stated limits refuse.
		for _, e := range res.Errors {
			if strings.Contains(e.Message, "YAML nodes") || strings.Contains(e.Message, "merge keys included") {
				t.Fatalf("small merge chain refused by a size limit: %v", e.Message)
			}
		}
	}
}

// #4: the counts are enforced by Validate and WireSet too (specs that do
// not come from compose: PUT spec, document PUT).
func TestSpecLimits_ValidateAndWireSet(t *testing.T) {
	svcs := map[string]Service{}
	for i := 0; i <= MaxSetServices; i++ {
		svcs[fmt.Sprintf("s%d", i)] = Service{Image: "registry.example.invalid/a:1"}
	}
	s := &ConfigurationSpec{Version: SpecVersion2, DesiredState: "RUNNING", Services: svcs}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "exceeds the limit of 100") {
		t.Fatalf("Validate: %v", err)
	}
	if _, err := s.WireSet(); err == nil || !strings.Contains(err.Error(), "exceeds the limit of 100") {
		t.Fatalf("WireSet: %v", err)
	}
	env := map[string]string{}
	for i := 0; i <= MaxMapKeys; i++ {
		env[fmt.Sprintf("K%d", i)] = "v"
	}
	s = &ConfigurationSpec{Version: SpecVersion2, DesiredState: "RUNNING",
		Services: map[string]Service{"app": {Image: "registry.example.invalid/a:1", Environment: env}}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "environment") {
		t.Fatalf("Validate environment: %v", err)
	}
	vols := map[string]SetVolume{}
	for i := 0; i <= MaxSetVolumes; i++ {
		vols[fmt.Sprintf("v%d", i)] = SetVolume{}
	}
	s = &ConfigurationSpec{Version: SpecVersion2, DesiredState: "RUNNING", Volumes: vols,
		Services: map[string]Service{"app": {Image: "registry.example.invalid/a:1"}}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "spec.volumes") {
		t.Fatalf("Validate volumes: %v", err)
	}
}
