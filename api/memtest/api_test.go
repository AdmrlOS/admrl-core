package memtest

import "testing"

func bp(b bool) *bool { return &b }

func TestValidate(t *testing.T) {
	ok := []Plan{
		{Impact: ImpactRunning, Placement: PlacementOnline},
		{Impact: ImpactStopped, Placement: PlacementOnline, Passes: 20},
		{Impact: ImpactStopped, Placement: PlacementOffline, KernelPasses: 17, TimeBudget: 43200},
		{Quick: true},
		{Quick: true, Impact: ImpactRunning, Placement: PlacementOnline},
		{Impact: ImpactRunning, Placement: PlacementOnline, TimeBudget: 60, Passes: 1},
	}
	for i, p := range ok {
		if err := p.Validate(); err != nil {
			t.Errorf("ok[%d] %+v: %v", i, p, err)
		}
	}
	bad := map[string]Plan{
		"offline+running": {Impact: ImpactRunning, Placement: PlacementOffline},
		"unknown impact":  {Impact: "paused", Placement: PlacementOnline},
		"unknown place":   {Impact: ImpactRunning, Placement: "nearline"},
		"missing impact":  {Placement: PlacementOnline},
		"missing place":   {Impact: ImpactRunning},
		"passes high":     {Impact: ImpactRunning, Placement: PlacementOnline, Passes: 21},
		"passes neg":      {Impact: ImpactRunning, Placement: PlacementOnline, Passes: -1},
		"kernel high":     {Impact: ImpactStopped, Placement: PlacementOffline, KernelPasses: 18},
		"budget low":      {Impact: ImpactRunning, Placement: PlacementOnline, TimeBudget: 59},
		"budget high":     {Impact: ImpactRunning, Placement: PlacementOnline, TimeBudget: 43201},
		"quick stopped":   {Quick: true, Impact: ImpactStopped, Placement: PlacementOnline},
		"quick offline":   {Quick: true, Impact: ImpactStopped, Placement: PlacementOffline},
	}
	for name, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: expected error for %+v", name, p)
		}
	}
}

func TestNormalizedDefaults(t *testing.T) {
	r := Plan{Impact: ImpactRunning, Placement: PlacementOnline}.Normalized()
	if r.Passes != 1 || r.TimeBudget != 7200 || r.KernelPasses != 0 || *r.BitFade {
		t.Errorf("running: %+v", r)
	}
	s := Plan{Impact: ImpactStopped, Placement: PlacementOnline}.Normalized()
	if s.Passes != 2 || !*s.BitFade || s.KernelPasses != 0 {
		t.Errorf("stopped: %+v", s)
	}
	o := Plan{Impact: ImpactStopped, Placement: PlacementOffline, HoldOnFailure: true}.Normalized()
	if o.Passes != 2 || o.KernelPasses != 4 || !*o.BitFade || !o.HoldOnFailure {
		t.Errorf("offline: %+v", o)
	}
	// explicit BitFade wins
	if *(Plan{Impact: ImpactStopped, Placement: PlacementOnline, BitFade: bp(false)}).Normalized().BitFade {
		t.Error("explicit false ignored")
	}
	if !*(Plan{Impact: ImpactRunning, Placement: PlacementOnline, BitFade: bp(true)}).Normalized().BitFade {
		t.Error("explicit true ignored")
	}
	// online plans drop offline-only fields
	on := Plan{Impact: ImpactRunning, Placement: PlacementOnline, KernelPasses: 9, HoldOnFailure: true}.Normalized()
	if on.KernelPasses != 0 || on.HoldOnFailure {
		t.Errorf("online kept offline fields: %+v", on)
	}
}

func TestNormalizedClamps(t *testing.T) {
	p := Plan{Impact: ImpactStopped, Placement: PlacementOffline, Passes: 99, KernelPasses: 99, TimeBudget: 1}.Normalized()
	if p.Passes != 20 || p.KernelPasses != 17 || p.TimeBudget != 60 {
		t.Errorf("high clamp: %+v", p)
	}
	p = Plan{Impact: ImpactStopped, Placement: PlacementOffline, Passes: -3, KernelPasses: -1, TimeBudget: 999999}.Normalized()
	if p.Passes != 1 || p.KernelPasses != 1 || p.TimeBudget != 43200 {
		t.Errorf("low clamp: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("normalized plan must validate: %v", err)
	}
}

func TestNormalizedQuick(t *testing.T) {
	q := Plan{Quick: true, Impact: ImpactStopped, Placement: PlacementOffline, Passes: 9, BitFade: bp(true), KernelPasses: 5, HoldOnFailure: true}.Normalized()
	if q.Impact != ImpactRunning || q.Placement != PlacementOnline || q.Passes != 1 || *q.BitFade ||
		q.KernelPasses != 0 || q.HoldOnFailure || q.MaxBytes != QuickMaxBytes || q.TimeBudget != 7200 {
		t.Errorf("quick: %+v", q)
	}
	if err := q.Validate(); err != nil {
		t.Errorf("normalized quick must validate: %v", err)
	}
	if small := (Plan{Quick: true, MaxBytes: 1 << 20}).Normalized(); small.MaxBytes != 1<<20 {
		t.Errorf("smaller cap overridden: %d", small.MaxBytes)
	}
}

func TestNormalizedDoesNotAlias(t *testing.T) {
	b := true
	p := Plan{Impact: ImpactRunning, Placement: PlacementOnline, BitFade: &b}
	n := p.Normalized()
	*n.BitFade = false
	if !b {
		t.Error("Normalized aliased BitFade pointer")
	}
}

func TestDefaultBitFade(t *testing.T) {
	if DefaultBitFade(Plan{Quick: true, Impact: ImpactStopped}) {
		t.Error("quick must be false")
	}
	if DefaultBitFade(Plan{Impact: ImpactRunning, Placement: PlacementOnline}) {
		t.Error("running must be false")
	}
	if !DefaultBitFade(Plan{Impact: ImpactStopped, Placement: PlacementOnline}) {
		t.Error("stopped must be true")
	}
}
