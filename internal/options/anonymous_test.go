package options

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAnonymousBrowsing(t *testing.T) {
	t.Parallel()

	const base, staff = "dc=example,dc=com", "ou=staff,dc=example,dc=com"

	tests := []struct {
		name                        string
		enabled                     bool
		baseDN, attributes          string
		restricted, withRestriction bool
		want                        AnonymousBrowsing
		wantErr                     string
	}{
		{name: "off ignores the scope", baseDN: "nonsense", attributes: "*"},
		{
			name: "on", enabled: true, baseDN: " " + staff, attributes: "cn, telephoneNumber,CN,",
			want: AnonymousBrowsing{Enabled: true, BaseDN: staff, Attributes: []string{"cn", "telephoneNumber"}},
		},
		{
			name: "the base DN itself, other case", enabled: true, baseDN: "DC=Example,DC=com", attributes: "cn",
			want: AnonymousBrowsing{Enabled: true, BaseDN: "DC=Example,DC=com", Attributes: []string{"cn"}},
		},
		{name: "no base", enabled: true, attributes: "cn", wantErr: "must be a DN at or below"},
		{name: "a base outside", enabled: true, baseDN: "ou=staff,dc=other,dc=com", attributes: "cn", wantErr: "must be a DN at or below"},
		{name: "a base above", enabled: true, baseDN: "dc=com", attributes: "cn", wantErr: "must be a DN at or below"},
		{name: "no attributes", enabled: true, baseDN: staff, attributes: " , ", wantErr: "at least one attribute"},
		{name: "all user attributes", enabled: true, baseDN: staff, attributes: "cn,*", wantErr: "not the name of an attribute"},
		{name: "all operational attributes", enabled: true, baseDN: staff, attributes: "+", wantErr: "not the name of an attribute"},
		{name: "an attribute option", enabled: true, baseDN: staff, attributes: "member;range=0-1", wantErr: "not the name of an attribute"},
		{name: "beside a restriction", enabled: true, baseDN: staff, attributes: "cn", restricted: true, wantErr: "the sign-in is restricted"},
		{
			name: "beside a restriction, permitted", enabled: true, baseDN: staff, attributes: "cn", restricted: true, withRestriction: true,
			want: AnonymousBrowsing{Enabled: true, BaseDN: staff, Attributes: []string{"cn"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseAnonymousBrowsing(tt.enabled, tt.baseDN, tt.attributes, base, tt.restricted, tt.withRestriction)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.False(t, got.Enabled)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParse_AnonymousBrowsing(t *testing.T) {
	defer setEnvVars(t, validEnvVarsForParse())()

	args := os.Args
	t.Cleanup(func() { os.Args = args })

	parse := func(t *testing.T, flags ...string) (*Opts, error) {
		t.Helper()
		resetFlags()
		os.Args = append([]string{args[0]}, flags...)

		return Parse()
	}

	t.Run("off by default", func(t *testing.T) {
		opts, err := parse(t)
		require.NoError(t, err)
		assert.False(t, opts.Anonymous.Enabled)
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("LDAP_ANONYMOUS_BROWSING", "true")
		t.Setenv("LDAP_ANONYMOUS_BASE_DN", "ou=staff,dc=example,dc=com")
		t.Setenv("LDAP_ANONYMOUS_ATTRIBUTES", "cn,telephoneNumber")

		opts, err := parse(t)
		require.NoError(t, err)
		assert.Equal(t, AnonymousBrowsing{
			Enabled: true, BaseDN: "ou=staff,dc=example,dc=com", Attributes: []string{"cn", "telephoneNumber"},
		}, opts.Anonymous)

		t.Setenv("LDAP_ALLOWED_USERS", "ab")

		_, err = parse(t)
		require.ErrorContains(t, err, "the sign-in is restricted")

		t.Setenv("LDAP_ALLOWED_USERS", "")
		t.Setenv("LDAP_ALLOWED_GROUPS", "cn=staff,dc=example,dc=com")

		_, err = parse(t)
		require.ErrorContains(t, err, "the sign-in is restricted")

		t.Setenv("LDAP_ANONYMOUS_WITH_LOGIN_RESTRICTION", "true")

		opts, err = parse(t)
		require.NoError(t, err)
		assert.True(t, opts.Anonymous.Enabled)
	})
}

func TestParseAnonymousBrowsingKeepsAnEscapedTrailingSpace(t *testing.T) {
	const base = `o=Example\ `

	scope, err := parseAnonymousBrowsing(true, " "+base+" ", "cn", base, false, false)
	if err != nil {
		t.Fatalf("the base DN with an escaped trailing space is refused: %v", err)
	}

	if scope.BaseDN != base {
		t.Errorf("BaseDN = %q, want %q", scope.BaseDN, base)
	}
}
