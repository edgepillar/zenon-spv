package verify

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestSaveHeaderState_ParentOpenFailureIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("parent-directory sync is not supported by this Windows path")
	}
	state := sampleState(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	openErr := errors.New("injected directory open failure")
	err := saveHeaderState(path, state, func(got string) (*os.File, error) {
		if filepath.Clean(got) != dir {
			t.Errorf("directory = %q, want parent directory", got)
		}
		return nil, openErr
	})
	if !errors.Is(err, openErr) {
		t.Fatalf("save error = %v, want wrapped directory error", err)
	}
	// Rename has already happened. An error means durability is unknown,
	// not that the previous file is guaranteed to remain on disk.
	loaded, loadErr := LoadHeaderState(path)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !reflect.DeepEqual(loaded, state) {
		t.Error("renamed file differs from candidate state")
	}
}

func TestSaveHeaderState_ParentSyncFailureIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("parent-directory sync is not supported by this Windows path")
	}
	dir := t.TempDir()
	closedDir, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := closedDir.Close(); err != nil {
		t.Fatal(err)
	}
	err = saveHeaderState(filepath.Join(dir, "state.json"), sampleState(t),
		func(string) (*os.File, error) { return closedDir, nil })
	if !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "sync parent directory") {
		t.Fatalf("save error = %v, want parent sync error", err)
	}
}

// A retained-only query may hold the state file open while a writer saves. The
// save must still replace the path, and the reader must keep the file it opened.
func TestSaveHeaderState_ReplacesPathUnderOpenReader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	older, newer := signedRetainedState(t, 3, 6), signedRetainedState(t, 5, 6)
	if err := SaveHeaderState(path, older); err != nil {
		t.Fatal(err)
	}
	reader, _, err := openStateInput(path, openReadOnlyStateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	if err := SaveHeaderState(path, newer); err != nil {
		t.Fatalf("save under an open reader: %v", err)
	}
	if held, err := decodeHeaderState(reader, MaxStateFileBytes); err != nil || !reflect.DeepEqual(held, older) {
		t.Fatalf("open reader did not keep its original state: %v", err)
	}
	if loaded, err := LoadHeaderState(path); err != nil || !reflect.DeepEqual(loaded, newer) {
		t.Fatalf("path does not hold the saved state: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("directory entries = %d, want only the state file: %v", len(entries), err)
	}
}

// The temporary file and the directory sync must use the directory that the
// kernel resolves for the state path, not the path with link/.. removed.
func TestStateSaveFollowsParentTraversalThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows removes link/.. before it follows links")
	}
	root := t.TempDir()
	resolved := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(resolved, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(resolved, "child"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	var synced string
	err := writeAtomicStateFile(root+"/link/../state.json", func(w io.Writer) error {
		staged, err := filepath.Glob(filepath.Join(resolved, ".spv-state-*"))
		if err != nil || len(staged) != 1 {
			t.Errorf("temporary file is not beside the state file: %v %v", staged, err)
		}
		_, err = io.WriteString(w, "saved")
		return err
	}, func(dir string) (*os.File, error) {
		synced = dir
		return os.Open(dir)
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(resolved)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.Stat(synced)
	if err != nil || !os.SameFile(want, got) {
		t.Fatalf("synced %q instead of the state file's directory: %v", synced, err)
	}
	raw, err := os.ReadFile(filepath.Join(resolved, "state.json"))
	if err != nil || string(raw) != "saved" {
		t.Fatalf("state file: %q %v", raw, err)
	}
}
