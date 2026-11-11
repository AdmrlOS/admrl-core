package deviceexit

import (
	"strings"
	"testing"
)

func TestRestoreRequestValidate(t *testing.T) {
	img := &Image{URL: "https://example.com/u.img", SHA256: strings.Repeat("a", 64)}
	ok := []Request{
		{Op: OpArm, Restore: &Restore{}},
		{Op: OpArm, Restore: &Restore{Fresh: true, Volumes: []VolumeMap{{Set: "shop", Name: "db", Dest: "/var/lib/postgresql", Mode: VolumeModeReplace}, {Set: "shop", Name: "tmp", Mode: VolumeModeSkip}}}, AutoConfirm: true},
		{Op: OpPlan},
		{Op: OpPlan, Restore: &Restore{SecretsDest: "/etc/admiral-secrets"}},
		{Op: OpArm, Image: img},
	}
	for i, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("ok[%d]: %v", i, err)
		}
	}
	bad := map[string]Request{
		"both":            {Op: OpArm, Image: img, Restore: &Restore{}},
		"neither":         {Op: OpArm},
		"plan image":      {Op: OpPlan, Image: img},
		"plan auto":       {Op: OpPlan, AutoConfirm: true},
		"confirm restore": {Op: OpConfirm, Restore: &Restore{}},
		"relative":        {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "var/x"}}}},
		"unclean":         {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "/var/../etc"}}}},
		"root":            {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "/"}}}},
		"proc":            {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "/proc/x"}}}},
		"esp":             {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "/boot/efi"}}}},
		"dup":             {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v"}, {Set: "s", Name: "v"}}}},
		"mode":            {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Mode: "overwrite"}}}},
		"skip dest":       {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s", Name: "v", Dest: "/x", Mode: VolumeModeSkip}}}},
		"no name":         {Op: OpArm, Restore: &Restore{Volumes: []VolumeMap{{Set: "s"}}}},
		"secrets":         {Op: OpArm, Restore: &Restore{SecretsDest: "/run/secrets"}},
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlanValidOp(t *testing.T) {
	for phase, want := range map[string]bool{"": true, PhaseIdle: true, PhaseAborted: true, PhaseArmed: false, PhaseStaged: false, PhaseWriting: false} {
		if got := ValidOp(phase, OpPlan); got != want {
			t.Errorf("ValidOp(%q, plan) = %v", phase, got)
		}
	}
}

func TestRestoreDefaults(t *testing.T) {
	if DefaultVolumeDest("shop", "db") != "/var/lib/admiral-volumes/shop/db" {
		t.Fatal(DefaultVolumeDest("shop", "db"))
	}
	f := false
	if !(Restore{}).CarryUnlisted() || (Restore{AllVolumes: &f}).CarryUnlisted() {
		t.Fatal("CarryUnlisted")
	}
}
