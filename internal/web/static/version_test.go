package static

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestHashFiles(t *testing.T) {
	hash := func(files map[string]string) string {
		t.Helper()

		fsys := fstest.MapFS{}
		for name, content := range files {
			fsys[name] = &fstest.MapFile{Data: []byte(content)}
		}

		sum, err := hashFiles(fsys)
		if err != nil {
			t.Fatalf("hashFiles: %v", err)
		}

		return sum
	}

	base := hash(map[string]string{"app.css": "a", "js/x.js": "b"})
	if len(base) != versionLength {
		t.Errorf("hash %q has %d digits, want %d", base, len(base), versionLength)
	}

	if again := hash(map[string]string{"js/x.js": "b", "app.css": "a"}); again != base {
		t.Errorf("the same files give %q and %q", base, again)
	}

	for name, files := range map[string]map[string]string{
		"changed content":            {"app.css": "a2", "js/x.js": "b"},
		"changed file in a folder":   {"app.css": "a", "js/x.js": "b2"},
		"renamed file":               {"app.css": "a", "js/y.js": "b"},
		"added file":                 {"app.css": "a", "js/x.js": "b", "js/z.js": ""},
		"content moved between them": {"app.css": "b", "js/x.js": "a"},
	} {
		if hash(files) == base {
			t.Errorf("%s: the hash does not change", name)
		}
	}
}

type brokenFS struct{}

func (brokenFS) Open(string) (fs.File, error) { return nil, errors.New("broken") }

func TestHashFiles_ReportsAnUnreadableFile(t *testing.T) {
	if sum, err := hashFiles(brokenFS{}); err == nil {
		t.Errorf("hashFiles = %q without an error", sum)
	}
}

func TestURL(t *testing.T) {
	if want, got := "/static/v/"+Version()+"/js/v2-graph.js", URL("js/v2-graph.js"); got != want || Version() == "" {
		t.Errorf("URL = %q, want %q", got, want)
	}
}
