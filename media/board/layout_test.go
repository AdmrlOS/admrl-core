package board_test

import (
	"context"
	"math"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func TestParseLayout(t *testing.T) {
	e := func(names ...string) []board.LayoutEntry {
		var out []board.LayoutEntry
		for i, n := range names {
			out = append(out, le(n, int64(2048*(i+1)), 1024))
		}
		return out
	}
	got, err := board.ParseLayout(e("EFI", "bootA", "BOOTB", "admrl-data", "MAIN"))
	if err != nil || got.A.Start != 4096 || got.B.Start != 6144 || got.Data.Start != 8192 || got.A.Size != 1024 {
		t.Fatalf("layout %+v %v", got, err)
	}
	for name, tc := range map[string]struct {
		names []string
		want  string
	}{
		"bootA twice":      {[]string{"bootA", "bootA", "bootB", "DATA"}, "duplicate partition name for bootA"},
		"bootB twice":      {[]string{"bootA", "bootB", "bootb", "DATA"}, "duplicate partition name for bootB"},
		"DATA twice":       {[]string{"bootA", "bootB", "DATA", "DATA"}, "duplicate partition name for DATA"},
		"DATA alias twice": {[]string{"bootA", "bootB", "DATA", "ADMRL-DATA"}, "duplicate partition name for DATA"},
		"MAIN twice":       {[]string{"bootA", "bootB", "DATA", "MAIN", "ADMRL-MAIN"}, "duplicate partition name for MAIN"},
	} {
		if _, err := board.ParseLayout(e(tc.names...)); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	for name, names := range map[string][]string{
		"no bootB":         {"bootA", "DATA"},
		"positional names": {"boot1", "boot2", "DATA"},
		"no DATA":          {"bootA", "bootB", "MAIN"},
	} {
		if _, err := board.ParseLayout(e(names...)); err == nil || !strings.Contains(err.Error(), "required partition missing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEntries(t *testing.T) {
	var tab media.Table
	tab.PartitionTable.Partitions = []struct {
		Start int64  `json:"start"`
		Size  int64  `json:"size"`
		Name  string `json:"name"`
		UUID  string `json:"uuid"`
	}{{Start: 10, Size: 20, Name: "bootA"}, {Start: 30, Size: 40, Name: "DATA"}}
	got := board.Entries(tab)
	if len(got) != 2 || got[0] != le("bootA", 10, 20) || got[1] != le("DATA", 30, 40) {
		t.Fatalf("%+v", got)
	}
}

func TestPartitionRanges(t *testing.T) {
	if err := board.ValidateRanges([]board.LayoutEntry{le("a", 1, 1), le("b", 2, 1)}, 512, 1536); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		entries       []board.LayoutEntry
		sector, image int64
	}{
		{[]board.LayoutEntry{le("a", 1, 2), le("b", 2, 1)}, 512, 4096},
		{[]board.LayoutEntry{le("a", -1, 1)}, 512, 4096},
		{[]board.LayoutEntry{le("a", 1, 0)}, 512, 4096},
		{[]board.LayoutEntry{le("a", 1, 9)}, 512, 4096},
		{[]board.LayoutEntry{le("a", math.MaxInt64, 1)}, 512, math.MaxInt64},
		{[]board.LayoutEntry{le("a", 1, math.MaxInt64)}, 512, math.MaxInt64},
		{[]board.LayoutEntry{le("a", 1, 1)}, math.MaxInt64, math.MaxInt64},
		{[]board.LayoutEntry{le("a", 1, 1)}, 0, 4096},
	} {
		if err := board.ValidateRanges(tc.entries, tc.sector, tc.image); err == nil {
			t.Fatalf("range accepted %+v", tc)
		}
	}
}

func TestPreflightLayout(t *testing.T) {
	ctx := context.Background()
	ti := boardsdktest.NewImage(t, "bootA=4", "bootB=4", "DATA=4", "MAIN=8")
	if err := board.PreflightLayout(ctx, ti.Path); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		layout []string
		want   string
	}{
		{[]string{"bootA=4", "DATA=4", "MAIN=8"}, "required partition missing"},
		{[]string{"bootA=4", "bootB=4", "MAIN=8"}, "required partition missing"},
		{[]string{"bootA=4", "bootA=4", "bootB=4", "DATA=4", "MAIN=8"}, "duplicate partition name"},
	} {
		bad := boardsdktest.NewImage(t, tc.layout...)
		if err := board.PreflightLayout(ctx, bad.Path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: want %q, got %v", tc.layout, tc.want, err)
		}
	}
	// A partition table that is not there is an error, not an empty layout.
	notImg := boardsdktest.PutFile(t, t.TempDir()+"/x.img", make([]byte, 4096))
	if err := board.PreflightLayout(ctx, notImg); err == nil {
		t.Error("image without a partition table accepted")
	}
	if err := board.PreflightLayout(ctx, "/nonexistent/x.img"); err == nil {
		t.Error("missing image accepted")
	}
}
