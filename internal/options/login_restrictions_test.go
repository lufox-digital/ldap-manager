package options

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAllowedUsers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		want    []string
		wantErr string
	}{
		{name: "unset means no restriction", raw: "", want: nil},
		{name: "two users", raw: "ab,ks", want: []string{"ab", "ks"}},
		{name: "spaces and a trailing comma", raw: " ab , ks ,", want: []string{"ab", "ks"}},
		{name: "only separators", raw: " , ,", wantErr: "names no user"},
		{name: "only spaces", raw: "  ", wantErr: "names no user"},
		{name: "a DN in the wrong option", raw: "cn=ab,ou=users,dc=example,dc=com", wantErr: "is part of a DN"},
		{name: "semicolon as separator", raw: "ab;ks", wantErr: "contains a semicolon"},
		{name: "quotes kept by the environment", raw: `"ab,ks"`, wantErr: "starts with a quote"},
		{name: "single quotes kept by the environment", raw: "'ab,ks'", wantErr: "starts with a quote"},
		{name: "quotes and a comment kept by the environment", raw: "'ab,ks' # admins", wantErr: "starts with a quote"},
		{name: "double quote without a counterpart", raw: `"ab,ks`, wantErr: "starts with a quote"},
		{name: "quotes around one name", raw: `ab,"ks"`, wantErr: "starts with a quote"},
		{name: "a name that starts with an apostrophe", raw: "'t-hooft,ks", want: []string{"'t-hooft", "ks"}},
		{name: "apostrophe inside a name", raw: "o'neil,ks", want: []string{"o'neil", "ks"}},
		{name: "apostrophes of separate names", raw: "'t-hooft,o'neil", want: []string{"'t-hooft", "o'neil"}},
		{name: "two apostrophes inside a quoted list", raw: "'o'neil,ks'", wantErr: "starts with a quote"},
		{name: "single quotes around one name", raw: "ab, 'ks'", wantErr: "starts with a quote"},
		{name: "single quotes around each name", raw: "'ab','ks'", wantErr: "starts with a quote"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseAllowedUsers(tt.raw)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseAllowedGroups(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		raw     string
		want    []string
		wantErr string
	}{
		{name: "unset means no restriction", raw: "", want: nil},
		{
			name: "one DN keeps its commas",
			raw:  "cn=LDAP-Manager-Access,ou=Groups,o=Example",
			want: []string{"cn=LDAP-Manager-Access,ou=Groups,o=Example"},
		},
		{
			name: "two DNs, spaces and a trailing semicolon",
			raw:  "cn=a,ou=g,dc=x ; cn=b,ou=g,dc=x;",
			want: []string{"cn=a,ou=g,dc=x", "cn=b,ou=g,dc=x"},
		},
		{
			name: "escaped semicolon and escaped backslash belong to the DN",
			raw:  `cn=a\;b,dc=x;cn=c\\,dc=x;cn=d\3Be,dc=x`,
			want: []string{`cn=a\;b,dc=x`, `cn=c\\,dc=x`, `cn=d\3Be,dc=x`},
		},
		{
			name: "an escaped space at the end belongs to the DN",
			raw:  `cn=x,ou=a\ ; cn=x,ou=b\\ ;cn=x,ou=c\   `,
			want: []string{`cn=x,ou=a\ `, `cn=x,ou=b\\`, `cn=x,ou=c\ `},
		},
		{name: "quotes kept by the environment", raw: "'cn=a,dc=x;cn=b,dc=x'", wantErr: "starts with a quote"},
		{name: "quotes and a comment kept by the environment", raw: "'cn=a,dc=x;cn=b,dc=x' # c", wantErr: "starts with a quote"},
		{name: "quote without a counterpart", raw: "'cn=a,dc=x", wantErr: "starts with a quote"},
		{name: "quotes around one DN", raw: "cn=a,dc=x;'cn=b,dc=x'", wantErr: "starts with a quote"},
		{name: "only separators", raw: " ; ;", wantErr: "names no group"},
		{name: "only spaces", raw: "  ", wantErr: "names no group"},
		{name: "not a DN", raw: "LDAP-Manager-Access", wantErr: "is not a DN"},
		{name: "one bad entry refuses the list", raw: "cn=a,dc=x;oops", wantErr: "is not a DN"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseAllowedGroups(tt.raw)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Parse hands both lists to the application and stops the start on a value
// that is set but restricts nothing.
func TestParse_LoginRestrictions(t *testing.T) {
	defer setEnvVars(t, validEnvVarsForParse())()

	args := os.Args
	t.Cleanup(func() { os.Args = args })

	parse := func(t *testing.T, flags ...string) (*Opts, error) {
		t.Helper()
		resetFlags()
		os.Args = append([]string{args[0]}, flags...)

		return Parse()
	}

	t.Run("unset", func(t *testing.T) {
		opts, err := parse(t)
		require.NoError(t, err)
		assert.Empty(t, opts.AllowedUsers)
		assert.Empty(t, opts.AllowedGroupDNs)
	})

	t.Run("environment and flag", func(t *testing.T) {
		t.Setenv("LDAP_ALLOWED_USERS", "ab,ks")
		t.Setenv("LDAP_ALLOWED_GROUPS", "cn=env,dc=x")

		opts, err := parse(t, "--allowed-groups=cn=a,dc=x;cn=b,dc=x")
		require.NoError(t, err)
		assert.Equal(t, []string{"ab", "ks"}, opts.AllowedUsers)
		assert.Equal(t, []string{"cn=a,dc=x", "cn=b,dc=x"}, opts.AllowedGroupDNs)
	})

	for _, name := range []string{"LDAP_ALLOWED_USERS", "LDAP_ALLOWED_GROUPS"} {
		t.Run(name+" without a name stops the start", func(t *testing.T) {
			t.Setenv(name, " ")

			_, err := parse(t)
			require.ErrorContains(t, err, "the value is set but names no")
		})
	}
}
