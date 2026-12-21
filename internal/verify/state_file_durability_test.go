package verify

import (
	"errors"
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
		if got != dir {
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
