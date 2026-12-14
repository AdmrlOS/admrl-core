package board_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func TestSlotFilesRequireCompleteMetadata(t *testing.T) {
	b, in := dispatchAssembly(t)
	for name, mutate := range map[string]func(*board.Inputs){
		"dispatch":     func(i *board.Inputs) { i.Dispatch = nil },
		"record":       func(i *board.Inputs) { i.Record = nil },
		"wrong record": func(i *board.Inputs) { i.Record = []byte(`{}`) },
		"dtb":          func(i *board.Inputs) { i.DTB = "" },
		"signature":    func(i *board.Inputs) { i.Signature = "" },
		"slot b": func(i *board.Inputs) {
			d := *i.Dispatch
			d.B = board.VerifiedDispatchSlot{}
			i.Dispatch = &d
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := in
			mutate(&copy)
			if _, err := board.SlotFiles(b, copy); err == nil {
				t.Fatal("incomplete metadata accepted")
			}
		})
	}
	if set, err := board.SlotFiles(nil, board.Inputs{}); err != nil || set != nil {
		t.Fatalf("no board: %v %v", set, err)
	}
	v1 := loadVector(t).Artifact
	if _, err := board.SlotFiles(&v1, board.Inputs{}); err == nil {
		t.Fatal("board without boot signature assembled")
	}
	if _, err := board.SlotFiles(nil, in); err == nil {
		t.Fatal("board files assembled without a board")
	}
}

func TestSlotFilesRebindEveryFile(t *testing.T) {
	b, in := dispatchAssembly(t)
	for name, mutate := range map[string]func(*board.Inputs){
		"dtb bytes changed":       func(i *board.Inputs) { os.WriteFile(i.DTB, []byte("tampered"), 0o600) },
		"signature bytes changed": func(i *board.Inputs) { os.WriteFile(i.Signature, []byte("tampered"), 0o600) },
		"selector bytes changed": func(i *board.Inputs) {
			os.WriteFile(i.Dispatch.A.Selector, []byte("admiral-dtb-path/v1\nother.dtb\n"), 0o600)
		},
		"selector signature changed": func(i *board.Inputs) { os.WriteFile(i.Dispatch.B.Signature, []byte("tampered"), 0o600) },
		"dtb is a symlink": func(i *board.Inputs) {
			link := filepath.Join(t.TempDir(), "dtb")
			data, _ := os.ReadFile(i.DTB)
			target := boardsdktest.PutFile(t, filepath.Join(t.TempDir(), "real"), data)
			os.Symlink(target, link)
			i.DTB = link
		},
		"tuple unsigned": func(i *board.Inputs) {
			d := *i.Dispatch
			d.A.Tuple.Signature = nil
			i.Dispatch = &d
		},
		"tuple for another revision": func(i *board.Inputs) {
			d := *i.Dispatch
			d.A.Tuple.Revision++
			i.Dispatch = &d
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, fresh := dispatchAssembly(t)
			mutate(&fresh)
			if _, err := board.SlotFiles(b, fresh); err == nil {
				t.Fatal("changed input accepted")
			}
		})
	}
	// A different artifact is no match for the tuples and files.
	other := *b
	other.Revision++
	if _, err := board.SlotFiles(&other, in); err == nil {
		t.Fatal("artifact differing from its dispatch accepted")
	}
}

// slotNames is the sorted file names of a slot set.
func slotNames(files []board.SlotFile) []string {
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return names
}

// The names media writes to /assets of an ISO are exactly the slot names.
func TestBoardFileNamesMatchSlotNames(t *testing.T) {
	b, in := dispatchAssembly(t)
	set, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	names := append([]string(nil), media.BoardFileNames...)
	sort.Strings(names)
	if got := slotNames(set.A); strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("slot %v media %v", got, names)
	}
	if got := slotNames(set.B); strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("slot B %v media %v", got, names)
	}
}

// A triple-signed board artifact and dispatch pass the strict decoders of
// both entry points (the cloud claim's board and board_dispatch, and the
// standalone spec.board_files) and reach the installer records on the media
// with their lists intact, under the agent's 32 KiB record bound. Without
// lists the records carry none.
func TestTaggedListsReachMediaRecords(t *testing.T) {
	b, in := dispatchAssembly(t)
	tuple := in.Dispatch.A.Tuple
	legacyRecord, err := board.ArtifactRecordJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	legacyDispatch, err := board.DispatchRecordJSON(tuple)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyRecord, []byte(`"signatures"`)) || bytes.Contains(legacyDispatch, []byte(`"signatures"`)) {
		t.Fatal("a record without lists carries a signatures member")
	}

	plainArt, _ := json.Marshal(b)
	artList := testTaggedList(b.KeyID, b.Signature)
	artJSON := withMember(t, plainArt, "signatures", artList)
	plainTuple, _ := json.Marshal(tuple)
	tupleList := testTaggedList(tuple.KeyID, tuple.Signature)
	tupleJSON := withMember(t, plainTuple, "signatures", tupleList)

	// Standalone: spec.board_files.artifact, with its dispatch tuple, read
	// strictly as the assembler reads it.
	var standalone updates.BoardArtifact
	dec := json.NewDecoder(bytes.NewReader(withMember(t, artJSON, "dispatch", tupleJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&standalone); err != nil {
		t.Fatalf("strict decoder refused the lists: %v", err)
	}
	rec, err := board.ArtifactRecordJSON(&standalone)
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, member(t, rec, "Artifact", "signatures"), artList) {
		t.Fatalf("standalone record lost the artifact list: %s", member(t, rec, "Artifact", "signatures"))
	}
	inner, _ := json.Marshal(standalone)
	if !sameJSON(t, member(t, inner, "dispatch", "signatures"), tupleList) {
		t.Fatal("standalone artifact lost its dispatch list")
	}

	// Cloud: the claim's board and board_dispatch.
	var board2 updates.BoardArtifact
	if err := json.Unmarshal(artJSON, &board2); err != nil {
		t.Fatalf("board decoder refused the lists: %v", err)
	}
	dispatchJSON, _ := json.Marshal(map[string]json.RawMessage{"a": tupleJSON, "b": tupleJSON})
	var dispatch updates.BoardDispatch
	if err := json.Unmarshal(dispatchJSON, &dispatch); err != nil {
		t.Fatalf("dispatch decoder refused the lists: %v", err)
	}
	if in.Record, err = board.ArtifactRecordJSON(&board2); err != nil {
		t.Fatal(err)
	}
	slotA, slotB := in.Dispatch.A, in.Dispatch.B
	slotA.Tuple, slotB.Tuple = dispatch.A, dispatch.B
	in.Dispatch = &board.VerifiedDispatch{A: slotA, B: slotB}
	set, err := board.SlotFiles(&board2, in)
	if err != nil {
		t.Fatal(err)
	}
	for slot, files := range map[string][]board.SlotFile{"a": set.A, "b": set.B} {
		seen := 0
		for _, f := range files {
			switch f.Name {
			case board.PairRecordFile:
				seen++
				if !sameJSON(t, member(t, f.Data, "Artifact", "signatures"), artList) {
					t.Fatalf("slot %s pair record lost the artifact list", slot)
				}
			case board.DispatchRecordFile:
				seen++
				if !sameJSON(t, member(t, f.Data, "signatures"), tupleList) {
					t.Fatalf("slot %s dispatch record lost the tuple list", slot)
				}
				// The agent reads the record with the strict tuple decoder.
				var back updates.BoardDispatchTuple
				if err := json.Unmarshal(f.Data, &back); err != nil {
					t.Fatalf("dispatch record does not decode strictly: %v", err)
				}
			default:
				continue
			}
			t.Logf("slot %s %s: %d bytes", slot, f.Name, len(f.Data))
			if len(f.Data) > 32768 {
				t.Fatalf("%s is %d bytes", f.Name, len(f.Data))
			}
		}
		if seen != 2 {
			t.Fatalf("slot %s: records missing", slot)
		}
	}
}

// fakeSlot is a board.Slot over a map; it counts the files created.
type fakeSlot struct {
	files   map[string]string
	created int
}

func (s *fakeSlot) Entries(context.Context) ([]string, error) {
	var out []string
	for n := range s.files {
		out = append(out, n)
	}
	return out, nil
}

func (s *fakeSlot) Create(_ context.Context, name string, data []byte) error {
	if _, ok := s.files[name]; ok {
		return errors.New("exists")
	}
	s.files[name] = string(data)
	s.created++
	return nil
}

func (s *fakeSlot) Read(_ context.Context, name string, limit int64) ([]byte, error) {
	return []byte(s.files[name]), nil
}

// A board build is refused on a slot that holds a statement or its
// signature list (any case, any folder) and writes nothing; a slot with the
// loader's other files and no statement takes the board files as before.
func TestWriteSlotFilesRefusesStatement(t *testing.T) {
	files := []board.SlotFile{{Name: "board.dtb", Data: []byte("dtb")}, {Name: "admrl-dtb.path", Data: []byte("board.dtb\n")}}
	for name, tc := range map[string]struct {
		files   map[string]string
		refused bool
	}{
		"statement and signatures": {boardsdktest.LoaderSlotFiles, true},
		"statement only":           {map[string]string{"bzImage": "k", "boot.stmt": "s"}, true},
		"signatures only":          {map[string]string{"bzImage": "k", "boot.sigs": "s"}, true},
		"upper case":               {map[string]string{"BOOT.STMT": "s"}, true},
		"in a folder":              {map[string]string{"x/boot.sigs": "s"}, true},
		"kernel and initrd":        {map[string]string{"bzImage": "k", "rootfs.cpio": "i"}, false},
		"similar names":            {map[string]string{"boot.stmt.old": "s", "myboot.sigs": "s"}, false},
		"empty slot":               {map[string]string{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			slot := &fakeSlot{files: map[string]string{}}
			for n, c := range tc.files {
				slot.files[n] = c
			}
			err := board.WriteSlotFiles(context.Background(), slot, files)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "statement") || slot.created != 0 {
					t.Fatalf("want refusal without writes, got %v (%d created)", err, slot.created)
				}
				return
			}
			if err != nil || slot.created != len(files) {
				t.Fatalf("want board files written, got %v (%d created)", err, slot.created)
			}
		})
	}
}

// Any board name already in the slot (case-insensitive, anywhere) is refused
// before a write.
func TestWriteSlotFilesRefusesExistingBoardNames(t *testing.T) {
	files := []board.SlotFile{{Name: "board.dtb", Data: []byte("dtb")}}
	for _, name := range []string{"legacy.dtb", "BOARD.DTB.SIG", "board.dtb/", "BOARD-ARTIFACT-V2.JSON", "admrl-dtb.path", "EFI/board-dispatch-v1.json", "admrl-dtb.path.sig", "x/y.DTB"} {
		slot := &fakeSlot{files: map[string]string{name: "x"}}
		if err := board.WriteSlotFiles(context.Background(), slot, files); err == nil || !strings.Contains(err.Error(), "already holds") || slot.created != 0 {
			t.Errorf("%s: %v (%d created)", name, err, slot.created)
		}
	}
}

// A slot whose read returns other bytes than were written fails the per-file
// readback.
type liarSlot struct{ fakeSlot }

func (s *liarSlot) Read(context.Context, string, int64) ([]byte, error) { return []byte("lies"), nil }

func TestWriteSlotFilesReadback(t *testing.T) {
	slot := &liarSlot{fakeSlot{files: map[string]string{}}}
	err := board.WriteSlotFiles(context.Background(), slot, []board.SlotFile{{Name: "board.dtb", Data: []byte("dtb")}})
	if err == nil || !strings.Contains(err.Error(), "readback mismatch") {
		t.Fatalf("%v", err)
	}
}

func TestWriteSlotsCompleteSeamFinalPass(t *testing.T) {
	set := &board.SlotSet{A: []board.SlotFile{{Name: "board.dtb", Data: []byte("a")}}, B: []board.SlotFile{{Name: "board.dtb", Data: []byte("b")}}}
	a, b := &fakeSlot{files: map[string]string{}}, &fakeSlot{files: map[string]string{}}
	layout := board.Layout{A: le("bootA", 1, 1), B: le("bootB", 2, 1)}
	open := func(e board.LayoutEntry) board.Slot {
		if e == layout.A {
			return a
		}
		return b
	}
	if err := board.WriteSlotsCompleteWith(context.Background(), layout, set, open); err != nil {
		t.Fatal(err)
	}
	if a.files["board.dtb"] != "a" || b.files["board.dtb"] != "b" {
		t.Fatalf("%v %v", a.files, b.files)
	}
	// A failure in slot B names the slot.
	b2 := &fakeSlot{files: map[string]string{"x.dtb": "old"}}
	err := board.WriteSlotsCompleteWith(context.Background(), layout, set, func(e board.LayoutEntry) board.Slot {
		if e == layout.A {
			return &fakeSlot{files: map[string]string{}}
		}
		return b2
	})
	if err == nil || !strings.HasPrefix(err.Error(), "bootb: ") {
		t.Fatalf("%v", err)
	}
}

func TestBootSlotsHookRefusals(t *testing.T) {
	hook := board.BootSlotsHook(nil, t.TempDir())
	if err := hook(context.Background(), "x.img", media.Table{}); err == nil {
		t.Fatal("hook without slot files ran")
	}
	b, in := dispatchAssembly(t)
	set, err := board.SlotFiles(b, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := board.BootSlotsHook(set, t.TempDir())(context.Background(), "x.img", media.Table{}); err == nil || !strings.Contains(err.Error(), "required partition missing") {
		t.Fatalf("empty table: %v", err)
	}
}

func TestProducerRelease(t *testing.T) {
	ctx := context.Background()
	const release = boardsdktest.BaseRelease
	receipt := func(schema, target, release string) string {
		return `{"schema":"` + schema + `","target":"` + target + `","version":"1.2.3","base_release":"` + release + `","files":{}}`
	}
	build := func(t *testing.T, content string) boardsdktest.Image {
		t.Helper()
		ti := boardsdktest.RealBase(t)
		if content != "" {
			boardsdktest.PutFAT(t, ti.Parts["bootA"], map[string]string{board.ProducerFile: content})
		}
		return ti
	}
	t.Run("reads the base release", func(t *testing.T) {
		ti := build(t, receipt("admiral.board-producer/v2", "nvidia-tegra234", release))
		got, err := board.ProducerRelease(ctx, ti.Path, "nvidia-tegra234", t.TempDir())
		if err != nil || got != release {
			t.Fatalf("%q %v", got, err)
		}
	})
	for name, tc := range map[string]struct {
		content string
		want    string
	}{
		"no receipt":     {"", "board-producer.json"},
		"other target":   {receipt("admiral.board-producer/v2", "x86", release), "target"},
		"other schema":   {receipt("admiral.board-producer/v1", "nvidia-tegra234", release), "board-producer/v2"},
		"not JSON":       {"nope", "board-producer/v2"},
		"bad release":    {receipt("admiral.board-producer/v2", "nvidia-tegra234", "a b"), "board-producer/v2"},
		"empty release":  {receipt("admiral.board-producer/v2", "nvidia-tegra234", ""), "board-producer/v2"},
		"release with =": {receipt("admiral.board-producer/v2", "nvidia-tegra234", "a=b"), "board-producer/v2"},
	} {
		t.Run(name, func(t *testing.T) {
			ti := build(t, tc.content)
			if got, err := board.ProducerRelease(ctx, ti.Path, "nvidia-tegra234", t.TempDir()); err == nil || got != "" || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%q %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestStatementToken(t *testing.T) {
	for token, want := range map[string]bool{
		"base-1.2.0-20261116000000-c4e136e": true,
		"a":                                 true,
		strings.Repeat("a", 128):            true,
		"":                                  false,
		strings.Repeat("a", 129):            false,
		"a b":                               false,
		"a=b":                               false,
		"a\tb":                              false,
		"a\x7fb":                            false,
		"é":                                 false,
	} {
		if got := board.StatementToken(token); got != want {
			t.Errorf("%q: %v, want %v", token, got, want)
		}
	}
}
