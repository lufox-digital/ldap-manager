package options

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// envFileVars are the variables that the files of these tests set. Parse
// writes the values of a file into the environment of the process.
var envFileVars = []string{"LDAP_SERVER", "LDAP_BASE_DN", "LDAP_ALLOWED_USERS", "LOG_LEVEL"}

// parseWithEnvFiles runs Parse in a directory that holds only the given files,
// with the required settings in the environment of the process.
func parseWithEnvFiles(t *testing.T, files map[string]string) (*Opts, error) {
	t.Helper()
	resetFlags()
	t.Chdir(t.TempDir())

	for name, content := range files {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, name := range envFileVars {
		t.Setenv(name, "") // restores the variable at the end of the test
		_ = os.Unsetenv(name)
	}

	t.Setenv("LDAP_SERVER", "ldap://directory.example.com")
	t.Setenv("LDAP_BASE_DN", "dc=example,dc=com")

	return Parse()
}

func TestParse_EnvFiles(t *testing.T) {
	const (
		local = "LDAP_ALLOWED_USERS=local\n"
		base  = "LDAP_ALLOWED_USERS=base\nLOG_LEVEL=error\nLDAP_BASE_DN=dc=file,dc=com\n"
	)

	tests := map[string]struct {
		files    map[string]string
		users    []string
		logLevel string
	}{
		"only .env":       {map[string]string{".env": base}, []string{"base"}, "error"},
		"only .env.local": {map[string]string{".env.local": local}, []string{"local"}, "info"},
		".env.local overrides .env": {
			map[string]string{".env.local": local, ".env": base}, []string{"local"}, "error",
		},
		"no file": {nil, nil, "info"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			opts, err := parseWithEnvFiles(t, tt.files)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if !slices.Equal(opts.AllowedUsers, tt.users) {
				t.Errorf("AllowedUsers = %q, want %q", opts.AllowedUsers, tt.users)
			}

			if opts.LogLevel.String() != tt.logLevel {
				t.Errorf("LogLevel = %q, want %q", opts.LogLevel, tt.logLevel)
			}

			if opts.LDAP.BaseDN != "dc=example,dc=com" {
				t.Errorf("BaseDN = %q: a file must not override the environment", opts.LDAP.BaseDN)
			}
		})
	}
}

// A link to a missing file is a file that an operator set up, for example on a
// volume that is not mounted, and not a file that was left out.
func TestParse_EnvFileLinkToAMissingFileStopsTheStart(t *testing.T) {
	for _, name := range []string{".env.local", ".env"} {
		t.Run(name, func(t *testing.T) {
			resetFlags()
			t.Chdir(t.TempDir())
			t.Setenv("LDAP_SERVER", "ldap://directory.example.com")
			t.Setenv("LDAP_BASE_DN", "dc=example,dc=com")

			if err := os.Symlink("missing/env", name); err != nil {
				t.Fatal(err)
			}

			if _, err := Parse(); err == nil || !strings.Contains(err.Error(), "could not load "+name+":") {
				t.Errorf("Parse = %v, want an error that names %s", err, name)
			}
		})
	}
}

// A file that exists and cannot be read may hold a restriction, so the
// application must not start without it. The error goes to the log and must not
// show the content of the file.
func TestParse_BrokenEnvFileStopsTheStart(t *testing.T) {
	const brokenEnvFile = "LDAP_ALLOWED_USERS\nLDAP_READONLY_PASSWORD=geheim\n" // pragma: allowlist secret

	for _, name := range []string{".env.local", ".env"} {
		t.Run(name, func(t *testing.T) {
			_, err := parseWithEnvFiles(t, map[string]string{name: brokenEnvFile})
			if err == nil {
				t.Fatalf("Parse accepted a broken %s", name)
			}

			if !strings.Contains(err.Error(), name+":") {
				t.Errorf("the error does not name the file: %v", err)
			}

			if strings.Contains(err.Error(), "geheim") {
				t.Errorf("the error shows the content of the file: %v", err)
			}
		})
	}
}
