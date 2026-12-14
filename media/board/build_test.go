package board_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/network"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

// boardBuild is a board IMG the way every caller builds one: SlotFiles for the
// verified inputs (after mutate), board.json on DATA, the slots in the
// BootSlots hook of media.Assemble. scratch is where the output is created.
func boardBuild(t *testing.T, ti boardsdktest.Image, scratch string, mutate func(*board.Inputs)) (string, error) {
	t.Helper()
	b, in := dispatchAssembly(t)
	if mutate != nil {
		mutate(&in)
	}
	set, err := board.SlotFiles(b, in)
	if err != nil {
		return "", err
	}
	assignment, err := board.AssignmentJSON(b)
	if err != nil {
		return "", err
	}
	job := media.Job{
		Format: "img", Base: ti.Take(t), Scratch: scratch,
		Agent:         boardsdktest.PutFile(t, filepath.Join(t.TempDir(), "agent"), []byte(boardsdktest.NewAgent)),
		Token:         "tok",
		InstallerMode: true,
		Files:         map[string][]byte{"board.json": assignment},
	}
	return media.Assemble(context.Background(), job, media.Hooks{BootSlots: board.BootSlotsHook(set, t.TempDir())})
}

// noOutput: a failed build leaves neither an output nor staging in scratch.
func noOutput(t *testing.T, scratch string) {
	t.Helper()
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("partial output or scratch retained: %v", left)
	}
}

func TestIMGBoardBothSlotsAndData(t *testing.T) {
	ti := boardsdktest.RealBase(t)
	scratch := t.TempDir()
	out, err := boardBuild(t, ti, scratch, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := ti.At(t, out)
	b, in := dispatchAssembly(t)
	set, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for part, files := range map[string][]board.SlotFile{"bootA": set.A, "bootB": set.B} {
		slot := o.Slot(part)
		names, err := slot.Entries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != len(files) {
			t.Errorf("%s holds %v", part, names)
		}
		for _, file := range files {
			got, err := slot.Read(ctx, file.Name, int64(len(file.Data)))
			if err != nil || !bytes.Equal(got, file.Data) {
				t.Errorf("%s %s readback %v", part, file.Name, err)
			}
		}
		boardsdktest.Run(t, "fsck.vfat", "-n", boardsdktest.ExtractPart(t, o.Parts[part]))
	}
	files := o.Data(t)
	assignment, _ := board.AssignmentJSON(b)
	for name, want := range map[string]string{"board.json": string(assignment), media.TokenFileName: "tok", "install_mode": "enabled", media.AgentFileName: boardsdktest.NewAgent, "preserved.txt": "keep"} {
		if files[name] != want {
			t.Errorf("DATA %s=%q, want %q", name, files[name], want)
		}
	}
	if _, ok := files[updates.BoardFile]; ok {
		t.Error("boot pair leaked onto DATA")
	}
	var agents []string
	for n := range files {
		if media.AgentRemovable(n) {
			agents = append(agents, n)
		}
	}
	if len(agents) != 1 || agents[0] != media.AgentFileName {
		t.Errorf("agents %v, want only %s", agents, media.AgentFileName)
	}
	if entries, _ := os.ReadDir(scratch); len(entries) != 1 {
		t.Fatalf("scratch holds %v", entries)
	}
}

func TestIMGBoardRefusals(t *testing.T) {
	b, in := dispatchAssembly(t)
	set, _ := board.SlotFiles(b, in)
	t.Run("layout refused before the image is touched", func(t *testing.T) {
		for _, tc := range []struct {
			layout []string
			want   string
		}{
			{[]string{"bootA=40", "DATA=16", "MAIN=120"}, "required partition missing"},
			{[]string{"bootA=40", "bootB=40", "MAIN=120"}, "required partition missing"},
			{[]string{"bootA=40", "bootA=40", "bootB=40", "DATA=16", "MAIN=120"}, "duplicate partition name"},
		} {
			ti := boardsdktest.RealBase(t, tc.layout...)
			scratch := t.TempDir()
			whole := media.Partition{Image: ti.Path, Size: 1 << 40}
			before := boardsdktest.SHA256File(t, ti.Path, whole)
			if err := board.PreflightLayout(context.Background(), ti.Path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v: preflight want %q, got %v", tc.layout, tc.want, err)
			}
			_, err := boardBuild(t, ti, scratch, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v: want %q, got %v", tc.layout, tc.want, err)
			}
			if boardsdktest.SHA256File(t, ti.Path, whole) != before {
				t.Fatal("base changed")
			}
			noOutput(t, scratch)
		}
	})
	for _, tc := range []struct {
		name string
		dir  bool
	}{{"legacy.dtb", false}, {"BOARD.DTB.SIG", false}, {"board.dtb", true}, {"BOARD-ARTIFACT-V2.JSON", false}, {"admrl-dtb.path", true}, {"EFI/board-dispatch-v1.json", false}} {
		t.Run(fmt.Sprintf("second slot collision %s dir=%v", tc.name, tc.dir), func(t *testing.T) {
			ti := boardsdktest.RealBase(t)
			spec := ti.Parts["bootB"].Mtools()
			if strings.Contains(tc.name, "/") {
				boardsdktest.Run(t, "mmd", "-i", spec, "::/"+filepath.Dir(tc.name))
			}
			if tc.dir {
				boardsdktest.Run(t, "mmd", "-i", spec, "::/"+tc.name)
			} else {
				src := boardsdktest.PutFile(t, filepath.Join(t.TempDir(), "x"), []byte("existing"))
				boardsdktest.Run(t, "mcopy", "-i", spec, src, "::/"+tc.name)
			}
			scratch := t.TempDir()
			out, err := boardBuild(t, ti, scratch, nil)
			if err == nil || out != "" || !strings.Contains(err.Error(), "already holds") {
				t.Fatalf("collision: %q %v", out, err)
			}
			noOutput(t, scratch)
		})
	}
	// A slot that fills up mid-set fails with mtools' error and leaves nothing.
	for _, failFile := range []string{updates.BoardBootSignatureFile, board.PairRecordFile, board.SelectorFile, board.DispatchRecordFile} {
		t.Run("second slot full at "+failFile, func(t *testing.T) {
			// FAT16 with 8 KiB clusters: a fixed root directory, so the free
			// space left is exactly the clusters of the files before failFile.
			ti := boardsdktest.RealBase(t)
			ti.Format(t, "bootB", "mkfs.vfat", "-F", "16", "-s", "16")
			const cb = 8192
			var before int
			for _, f := range set.B {
				if f.Name == failFile {
					break
				}
				before += (len(f.Data) + cb - 1) / cb * cb
			}
			info := boardsdktest.Run(t, "mdir", "-i", ti.Parts["bootB"].Mtools(), "::/")
			lines := strings.Split(strings.TrimSpace(info), "\n")
			free, _ := strconv.Atoi(strings.ReplaceAll(strings.Fields(lines[len(lines)-1])[0], " ", ""))
			if f := strings.Fields(lines[len(lines)-1]); len(f) > 3 {
				free, _ = strconv.Atoi(strings.Join(f[:len(f)-2], ""))
			}
			fill := int64(free - before)
			filler := filepath.Join(t.TempDir(), "filler")
			os.WriteFile(filler, nil, 0o600)
			os.Truncate(filler, fill)
			boardsdktest.Run(t, "mcopy", "-i", ti.Parts["bootB"].Mtools(), filler, "::/filler")
			scratch := t.TempDir()
			out, err := boardBuild(t, ti, scratch, nil)
			if err == nil || out != "" || !strings.Contains(err.Error(), failFile) {
				t.Fatalf("full slot: %q %v", out, err)
			}
			noOutput(t, scratch)
		})
	}
	t.Run("not FAT", func(t *testing.T) {
		ti := boardsdktest.RealBase(t)
		ti.Format(t, "bootB", "mkfs.ext4", "-q", "-F")
		scratch := t.TempDir()
		if _, err := boardBuild(t, ti, scratch, nil); err == nil || !strings.Contains(err.Error(), "not FAT") {
			t.Fatalf("ext4 slot: %v", err)
		}
		noOutput(t, scratch)
	})
}

// corruptingSlot is slot B of a pair whose first operation changes a file of
// slot A, as another writer would.
type corruptingSlot struct {
	media.FATSlot
	a      media.FATSlot
	target string
	done   bool
}

func (c *corruptingSlot) Entries(ctx context.Context) ([]string, error) {
	if !c.done {
		c.done = true
		src := filepath.Join(c.a.Scratch, "corrupt")
		if err := os.WriteFile(src, []byte("changed"), 0o600); err != nil {
			return nil, err
		}
		if _, _, err := media.Tool(ctx, nil, "mcopy", "-o", "-i", c.a.P.Mtools(), src, "::/"+c.target); err != nil {
			return nil, errors.Join(errors.New("test corruption failed"), err)
		}
	}
	return c.FATSlot.Entries(ctx)
}

// The independent final pass reads BOTH slots again after both were written,
// so a change to slot A while slot B is written is caught before DATA.
func TestIMGBoardFinalPassBeforeData(t *testing.T) {
	b, in := dispatchAssembly(t)
	set, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{board.PairRecordFile, board.SelectorSignatureFile} {
		t.Run(target, func(t *testing.T) {
			ti := boardsdktest.RealBase(t)
			tab, err := media.ReadTable(context.Background(), ti.Path)
			if err != nil {
				t.Fatal(err)
			}
			layout, err := board.ParseLayout(board.Entries(tab))
			if err != nil {
				t.Fatal(err)
			}
			scratch := t.TempDir()
			fat := func(e board.LayoutEntry) media.FATSlot {
				return media.FATSlot{P: media.Partition{Image: ti.Path, Offset: e.Start * 512, Size: e.Size * 512}, Scratch: scratch}
			}
			// Slot A is corrupted by the first operation on slot B.
			corrupt := &corruptingSlot{target: target}
			err = board.WriteSlotsCompleteWith(context.Background(), layout, set, func(e board.LayoutEntry) board.Slot {
				if e == layout.A {
					corrupt.a = fat(e)
					return corrupt.a
				}
				corrupt.FATSlot = fat(e)
				return corrupt
			})
			if err == nil || !strings.Contains(err.Error(), "boota") || !strings.Contains(err.Error(), target) || !strings.Contains(err.Error(), "final") {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// The statement files of a loader base, a GRUB base and a base whose slots
// carry a statement.

// A board build writes the statement files into both slots, read back, and
// touches nothing else.
func TestIMGBoardStatementOnLoaderBase(t *testing.T) {
	ctx := context.Background()
	ti := boardsdktest.LoaderBoardBase(t)
	out, err := boardBuild(t, ti, t.TempDir(), func(in *board.Inputs) {
		in.Statement = statementFiles(t, testStatementBytes, testSignaturesBytes)
	})
	if err != nil {
		t.Fatal(err)
	}
	o := ti.At(t, out)
	for _, part := range []string{"bootA", "bootB"} {
		for name, want := range map[string][]byte{"boot.stmt": testStatementBytes, "boot.sigs": testSignaturesBytes, "Image": []byte("kernel"), "rootfs.cpio": []byte("initrd")} {
			got, err := o.Slot(part).Read(ctx, name, 1<<20)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s %s: %q %v", part, name, got, err)
			}
		}
		if got, err := o.Slot(part).Read(ctx, "board.dtb", 1<<22); err != nil || len(got) == 0 {
			t.Errorf("%s board.dtb: %v", part, err)
		}
	}
	if boardsdktest.SHA256File(t, ti.Path, ti.Parts["efi"]) != boardsdktest.SHA256File(t, out, o.Parts["efi"]) {
		t.Error("ESP changed by a board build")
	}
}

// A loader base without the statement and a GRUB base with it are refused
// before any write.
func TestIMGBoardStatementRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		base      func(testing.TB) boardsdktest.Image
		statement bool
		msg       string
	}{
		"loader base without statement": {boardsdktest.LoaderBoardBase, false, "board statement"},
		"grub base with statement":      {boardsdktest.GRUBBoardBase, true, "without the admiral-boot loader"},
	} {
		t.Run(name, func(t *testing.T) {
			ti := tc.base(t)
			scratch := t.TempDir()
			_, err := boardBuild(t, ti, scratch, func(in *board.Inputs) {
				if tc.statement {
					in.Statement = statementFiles(t, testStatementBytes, testSignaturesBytes)
				}
			})
			if err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("want %q, got %v", tc.msg, err)
			}
			noOutput(t, scratch)
		})
	}
}

// A board build on a GRUB base is what it was: exactly the board files in both
// slots, the ESP untouched, no statement files.
func TestIMGBoardGRUBBaseUnchanged(t *testing.T) {
	ctx := context.Background()
	ti := boardsdktest.GRUBBoardBase(t)
	out, err := boardBuild(t, ti, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	o := ti.At(t, out)
	b, in := dispatchAssembly(t)
	set, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"Image": true, "rootfs.cpio": true}
	for _, f := range set.A {
		want[f.Name] = true
	}
	for _, part := range []string{"bootA", "bootB"} {
		names, err := o.Slot(part).Entries(ctx)
		if err != nil || len(names) != len(want) {
			t.Fatalf("%s holds %v %v", part, names, err)
		}
		sort.Strings(names)
		for _, n := range names {
			if !want[n] {
				t.Errorf("%s holds unexpected %s", part, n)
			}
		}
	}
	if boardsdktest.SHA256File(t, ti.Path, ti.Parts["efi"]) != boardsdktest.SHA256File(t, out, o.Parts["efi"]) {
		t.Error("ESP changed by a board build")
	}
}

// A board build on a base whose slot carries a statement fails and leaves no
// output (the board files would make the loader refuse the slot).
func TestIMGBoardRefusesStatementBase(t *testing.T) {
	ti := boardsdktest.StatementBase(t)
	scratch := t.TempDir()
	if _, err := boardBuild(t, ti, scratch, nil); err == nil || !strings.Contains(err.Error(), "statement") {
		t.Fatalf("want statement refusal, got %v", err)
	}
	noOutput(t, scratch)
}

// Plain assembly (no secure_boot, no board; with and without a workload) writes
// DATA and MAIN only: the ESP and both slots of a loader base come out
// byte-identical, so records and statements reach the customer unchanged.
func TestPlainAssemblyKeepsLoaderBootPartitions(t *testing.T) {
	ti := boardsdktest.StatementBase(t)
	root := t.TempDir()
	agent := boardsdktest.PutFile(t, filepath.Join(root, "agent"), []byte(boardsdktest.NewAgent))
	tar := filepath.Join(root, "nginx-amd64-sha256-abc.tar")
	if err := os.WriteFile(tar, bytes.Repeat([]byte("L"), 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, withWorkload := range map[string]bool{"no workload": false, "workload": true} {
		t.Run(name, func(t *testing.T) {
			job := media.Job{Format: "img", Base: ti.Take(t), Scratch: t.TempDir(), Agent: agent, Token: "tok"}
			if withWorkload {
				job.Network = &network.NetworkConfiguration{Interfaces: []network.InterfaceConfig{}}
				job.Workload = &container.Configuration{Image: "nginx:1"}
				job.WorkloadTar = tar
			}
			out, err := media.Assemble(context.Background(), job, media.Hooks{})
			if err != nil {
				t.Fatal(err)
			}
			o := ti.At(t, out)
			if o.Data(t)[media.TokenFileName] != "tok" {
				t.Fatal("DATA not written")
			}
			for _, part := range []string{"efi", "bootA", "bootB"} {
				if boardsdktest.SHA256File(t, ti.Path, ti.Parts[part]) != boardsdktest.SHA256File(t, out, o.Parts[part]) {
					t.Errorf("%s changed by plain assembly", part)
				}
			}
		})
	}
}
