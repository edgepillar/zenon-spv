package verify

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reports carry only the name of a reason, so the document must explain each one.
func TestReasonCodesAreDocumented(t *testing.T) {
	docs := filepath.Join("..", "..", "docs")
	if _, err := os.Stat(docs); errors.Is(err, fs.ErrNotExist) {
		t.Skip("this checkout has no docs") // The core CI checkout leaves them out. The full CI checks this.
	}
	raw, err := os.ReadFile(filepath.Join(docs, "verification-reports.md"))
	if err != nil {
		t.Fatal(err)
	}
	known := 0
	for r := ReasonOK; !strings.HasPrefix(r.String(), "ReasonCode("); r++ {
		known++
		if n := strings.Count(string(raw), "\n| `"+r.String()+"` |"); n != 1 {
			t.Errorf("%s has %d rows in docs/verification-reports.md, want 1", r, n)
		}
	}
	if rows := strings.Count(string(raw), "\n| `Reason"); rows != known {
		t.Errorf("the document has %d reason rows for %d codes", rows, known)
	}
}
