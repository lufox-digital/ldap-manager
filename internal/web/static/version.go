package static

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sync"
)

const (
	// Prefix is the path below which the embedded files are served.
	Prefix = "/static"
	// VersionPrefix is the path below which a content hash precedes the name
	// of a file. A relative reference inside a file, such as a module import,
	// a url() or an icon of the web manifest, therefore keeps the hash.
	VersionPrefix = Prefix + "/v"

	// versionLength is the number of hex digits of the hash in a URL.
	versionLength = 16
)

// embeddedVersion hashes the embedded files once per process.
var embeddedVersion = sync.OnceValue(func() string {
	version, err := hashFiles(Static)
	if err != nil {
		return ""
	}

	return version
})

// Version returns the content hash of all embedded files. It changes when any
// of them changes, and two builds with the same files share it. It is empty
// when the files cannot be read.
func Version() string {
	return embeddedVersion()
}

// URL returns the address of an embedded file, for example
// "/static/v/<hash>/app.css" for "app.css". A new version of the application
// with other files has other addresses, so a browser never combines a page
// with the files of another version.
func URL(name string) string {
	version := Version()
	if version == "" {
		return Prefix + "/" + name
	}

	return VersionPrefix + "/" + version + "/" + name
}

// hashFiles returns a hash of the names and contents of all files in fsys.
func hashFiles(fsys fs.FS) (string, error) {
	sum := sha256.New()

	err := fs.WalkDir(fsys, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		content, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}

		// The lengths keep a name apart from the content that follows it.
		_, _ = fmt.Fprintf(sum, "%d %s %d ", len(name), name, len(content))
		_, _ = sum.Write(content)

		return nil
	})
	if err != nil {
		return "", fmt.Errorf("hash the embedded files: %w", err)
	}

	return hex.EncodeToString(sum.Sum(nil))[:versionLength], nil
}
