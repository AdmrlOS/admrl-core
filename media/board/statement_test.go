package board_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

// Board statement (W4-D22): a board build on a loader base writes boot.stmt and
// boot.sigs into both slots; a loader base without them is refused; a GRUB
// base takes none.

var (
	testStatementBytes  = []byte("admiral.boot/v1\ntarget=nvidia-tegra234\nentry=board.dtb\n")
	testSignaturesBytes = bytes.Repeat([]byte{0x5a}, 2000)
)

func testStatementDescriptor(base string, stmt, sigs []byte) *updates.BoardLoaderStatement {
	return &updates.BoardLoaderStatement{
		Statement:  updates.BoardDispatchBlob{URL: base + "/boot.stmt", SHA256: hashBoard(stmt), Size: int64(len(stmt))},
		Signatures: updates.BoardDispatchBlob{URL: base + "/boot.sigs", SHA256: hashBoard(sigs), Size: int64(len(sigs))},
	}
}

// statementFiles writes a verified descriptor's blobs to disk without a server.
func statementFiles(t *testing.T, stmt, sigs []byte) *board.VerifiedStatement {
	t.Helper()
	dir := t.TempDir()
	return &board.VerifiedStatement{
		Desc: *testStatementDescriptor("https://blobs.test", stmt, sigs),
		Stmt: boardsdktest.PutFile(t, filepath.Join(dir, "stmt"), stmt),
		Sigs: boardsdktest.PutFile(t, filepath.Join(dir, "sigs"), sigs),
	}
}

func TestSlotFilesCarryStatement(t *testing.T) {
	b, in := dispatchAssembly(t)
	plain, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plain.A {
		if f.Name == "boot.stmt" || f.Name == "boot.sigs" {
			t.Fatalf("a build without a statement writes %s", f.Name)
		}
	}
	in.Statement = statementFiles(t, testStatementBytes, testSignaturesBytes)
	got, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	for slot, files := range map[string][]board.SlotFile{"a": got.A, "b": got.B} {
		want := plain.A
		if slot == "b" {
			want = plain.B
		}
		if len(files) != len(want)+2 {
			t.Fatalf("slot %s holds %d files, want %d", slot, len(files), len(want)+2)
		}
		for i, f := range want {
			if files[i].Name != f.Name || !bytes.Equal(files[i].Data, f.Data) {
				t.Errorf("slot %s file %s changed", slot, f.Name)
			}
		}
		tail := files[len(files)-2:]
		if tail[0].Name != "boot.stmt" || !bytes.Equal(tail[0].Data, testStatementBytes) || tail[1].Name != "boot.sigs" || !bytes.Equal(tail[1].Data, testSignaturesBytes) {
			t.Errorf("slot %s statement files %q %q", slot, tail[0].Name, tail[1].Name)
		}
	}
	for name, mutate := range map[string]func(*board.VerifiedStatement){
		"statement bytes differ": func(s *board.VerifiedStatement) {
			boardsdktest.PutFile(t, s.Stmt, bytes.ToUpper(testStatementBytes))
		},
		"signatures bytes differ": func(s *board.VerifiedStatement) {
			boardsdktest.PutFile(t, s.Sigs, bytes.Repeat([]byte{0x5b}, len(testSignaturesBytes)))
		},
		"statement size differs": func(s *board.VerifiedStatement) { s.Desc.Statement.Size++ },
		"statement too large": func(s *board.VerifiedStatement) {
			boardsdktest.PutFile(t, s.Stmt, make([]byte, updates.MaxBoardLoaderStatementSize+1))
		},
		"signatures too large": func(s *board.VerifiedStatement) {
			boardsdktest.PutFile(t, s.Sigs, make([]byte, updates.MaxBoardLoaderSignaturesSize+1))
		},
		"statement missing": func(s *board.VerifiedStatement) { os.Remove(s.Stmt) },
	} {
		t.Run(name, func(t *testing.T) {
			st := statementFiles(t, testStatementBytes, testSignaturesBytes)
			mutate(st)
			in.Statement = st
			if _, err := board.SlotFiles(b, in); err == nil {
				t.Fatal("changed statement accepted")
			}
		})
	}
}

func TestCheckStatementBase(t *testing.T) {
	with := []board.SlotFile{{Name: "board.dtb"}, {Name: "boot.stmt"}, {Name: "boot.sigs"}}
	without := []board.SlotFile{{Name: "board.dtb"}}
	for name, tc := range map[string]struct {
		loader  bool
		files   []board.SlotFile
		refused bool
	}{
		"loader with statement":    {true, with, false},
		"loader without statement": {true, without, true},
		"grub without statement":   {false, without, false},
		"grub with statement":      {false, with, true},
	} {
		t.Run(name, func(t *testing.T) {
			err := board.CheckStatementBase(tc.loader, tc.files)
			if (err != nil) != tc.refused {
				t.Fatalf("got %v, refused=%v", err, tc.refused)
			}
		})
	}
}

func TestHoldsLoader(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		base func(testing.TB) boardsdktest.Image
		want bool
	}{
		"loader": {boardsdktest.LoaderBoardBase, true},
		"grub":   {boardsdktest.GRUBBoardBase, false},
		"no esp": {func(t testing.TB) boardsdktest.Image { return boardsdktest.RealBase(t) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			ti := tc.base(t)
			tab, err := media.ReadTable(ctx, ti.Path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := board.HoldsLoader(ctx, ti.Path, tab, t.TempDir())
			if err != nil || got != tc.want {
				t.Fatalf("got %v %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestHoldsLoaderEveryCase(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"finalized ESP":     {boardsdktest.LoaderESPFiles, true},
		"upper-case folder": {map[string]string{"EFI/BOOT/BOOTX64.EFI": "grub", "EFI/ADMIRAL-BOOT/R0/RECORD": "r"}, true},
		"one file":          {map[string]string{"EFI/BOOT/BOOTX64.EFI": "grub", "EFI/admiral-boot/x": "x"}, true},
		"GRUB only":         {map[string]string{"EFI/BOOT/BOOTX64.EFI": "grub", "EFI/grub/grub.cfg": "cfg"}, false},
		"similar folder":    {map[string]string{"EFI/BOOT/BOOTX64.EFI": "grub", "EFI/admiral-bootold/x": "x"}, false},
		"folder elsewhere":  {map[string]string{"EFI/BOOT/BOOTX64.EFI": "grub", "other/EFI/admiral-boot/x": "x"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			boardsdktest.RequireTools(t, "mkfs.vfat", "mdir", "mcopy", "mmd")
			ti := boardsdktest.NewImage(t, "efi=40", "bootA=8", "bootB=8", "DATA=8")
			ti.Format(t, "efi", "mkfs.vfat", "-F", "32")
			boardsdktest.PutFAT(t, ti.Parts["efi"], tc.files)
			tab, err := media.ReadTable(ctx, ti.Path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := board.HoldsLoader(ctx, ti.Path, tab, t.TempDir())
			if err != nil || got != tc.want {
				t.Fatalf("got %v %v, want %v", got, err, tc.want)
			}
		})
	}
	t.Run("efi partition that is not FAT is an error", func(t *testing.T) {
		boardsdktest.RequireTools(t, "mkfs.ext4")
		ti := boardsdktest.NewImage(t, "efi=8", "bootA=8", "bootB=8", "DATA=8")
		ti.Format(t, "efi", "mkfs.ext4", "-q", "-F")
		tab, err := media.ReadTable(ctx, ti.Path)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := board.HoldsLoader(ctx, ti.Path, tab, t.TempDir()); err == nil || got {
			t.Fatalf("got %v %v", got, err)
		}
	})
}

func TestDownloadStatement(t *testing.T) {
	ctx := context.Background()
	blobs := map[string][]byte{"/boot.stmt": testStatementBytes, "/boot.sigs": testSignaturesBytes}
	fetch := func(t *testing.T, edit func(*updates.BoardLoaderStatement)) (*board.VerifiedStatement, *requestLog, string, error) {
		t.Helper()
		srv := newRequestLog(t, blobs)
		desc := testStatementDescriptor(srv.URL, testStatementBytes, testSignaturesBytes)
		if edit != nil {
			edit(desc)
		}
		dir := t.TempDir()
		st, err := board.DownloadStatement(ctx, srv.Client(), dir, *desc)
		return st, srv, dir, err
	}
	t.Run("downloads both blobs", func(t *testing.T) {
		st, srv, _, err := fetch(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(srv.requests(), ","); got != "/boot.stmt,/boot.sigs" {
			t.Fatalf("requests %q", got)
		}
		files, err := board.StatementFiles(st)
		if err != nil || files[0].Name != "boot.stmt" || files[1].Name != "boot.sigs" || !bytes.Equal(files[0].Data, testStatementBytes) || !bytes.Equal(files[1].Data, testSignaturesBytes) {
			t.Fatalf("files %v", err)
		}
	})
	for name, edit := range map[string]func(*updates.BoardLoaderStatement){
		"statement checksum":    func(d *updates.BoardLoaderStatement) { d.Statement.SHA256 = hashBoard([]byte("other")) },
		"signatures checksum":   func(d *updates.BoardLoaderStatement) { d.Signatures.SHA256 = hashBoard([]byte("other")) },
		"statement size":        func(d *updates.BoardLoaderStatement) { d.Statement.Size++ },
		"statement over bound":  func(d *updates.BoardLoaderStatement) { d.Statement.Size = 4105 },
		"signatures over bound": func(d *updates.BoardLoaderStatement) { d.Signatures.Size = 98305 },
		"statement url":         func(d *updates.BoardLoaderStatement) { d.Statement.URL = "http://blobs.test/boot.stmt" },
		"signatures missing":    func(d *updates.BoardLoaderStatement) { d.Signatures.URL += "-missing" },
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			st, _, dir, err := fetch(t, edit)
			if st != nil || err == nil {
				t.Fatalf("got %v %v", st, err)
			}
			emptyDir(t, dir)
		})
	}
}

// The bounds are the wire's: 4,104 bytes of statement and 98,304 of signatures,
// exact on the boundary, even when the server serves the full blob.
func TestDownloadStatementBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		stmt, sigs int
		refused    bool
	}{
		"at both bounds":        {4104, 98304, false},
		"statement over bound":  {4105, 100, true},
		"signatures over bound": {100, 98305, true},
	} {
		t.Run(name, func(t *testing.T) {
			stmt, sigs := bytes.Repeat([]byte{'s'}, tc.stmt), bytes.Repeat([]byte{'g'}, tc.sigs)
			srv := newRequestLog(t, map[string][]byte{"/boot.stmt": stmt, "/boot.sigs": sigs})
			dir := t.TempDir()
			st, err := board.DownloadStatement(context.Background(), srv.Client(), dir, *testStatementDescriptor(srv.URL, stmt, sigs))
			if tc.refused != (err != nil) || tc.refused != (st == nil) {
				t.Fatalf("refused=%v, got %v %v", tc.refused, st, err)
			}
			if tc.refused {
				emptyDir(t, dir)
			}
		})
	}
}
