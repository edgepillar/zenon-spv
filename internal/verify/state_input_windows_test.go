package verify

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A foreign reader that withholds delete sharing still blocks replacement. The
// save must report that and leave the previous state and no temporary file.
func TestSaveHeaderState_BlockedReplacementKeepsPriorState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	older := signedRetainedState(t, 3, 6)
	if err := SaveHeaderState(path, older); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	err = SaveHeaderState(path, signedRetainedState(t, 5, 6))
	if err == nil {
		t.Fatal("save reported success under a reader that withholds delete sharing")
	}
	// Both attempts failed, and the second one can name another cause.
	if !strings.Contains(err.Error(), "(second attempt: ") {
		t.Fatalf("save hides why the second attempt failed: %v", err)
	}
	if loaded, err := LoadHeaderState(path); err != nil || !reflect.DeepEqual(loaded, older) {
		t.Fatalf("blocked save changed the previous state: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("directory entries = %d, want only the state file: %v", len(entries), err)
	}
}
