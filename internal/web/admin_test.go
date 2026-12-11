package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

func TestUserIsAdmin(t *testing.T) {
	const adminGroup = "cn=admins,ou=groups,dc=example,dc=com"

	tests := []struct {
		name       string
		adminGroup string
		user       ldap.User
		want       bool
	}{
		{
			name: "adminCount marks an admin regardless of group config",
			user: ldap.User{AdminCount: true},
			want: true,
		},
		{
			name:       "member of the configured admin group",
			adminGroup: adminGroup,
			user:       ldap.User{Groups: []string{adminGroup}},
			want:       true,
		},
		{
			name:       "membership match is case-insensitive",
			adminGroup: adminGroup,
			user:       ldap.User{Groups: []string{"CN=Admins,OU=Groups,DC=example,DC=com"}},
			want:       true,
		},
		{
			name:       "not a member and no adminCount",
			adminGroup: adminGroup,
			user:       ldap.User{Groups: []string{"cn=other,ou=groups,dc=example,dc=com"}},
			want:       false,
		},
		{
			name: "no admin group configured and no adminCount: nobody is admin (OpenLDAP lockout)",
			user: ldap.User{Groups: []string{adminGroup}},
			want: false,
		},
		{
			// The adminGroupDN != "" guard exists for exactly this: a directory
			// that returns an empty-string group entry must not match an unset
			// admin group, since IsMemberOf("") would otherwise be true.
			name: "empty group entry with no admin group configured is not admin",
			user: ldap.User{Groups: []string{""}},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &App{adminGroupDN: tt.adminGroup}
			if got := a.userIsAdmin(&tt.user); got != tt.want {
				t.Errorf("userIsAdmin() = %v, want %v", got, tt.want)
			}
		})
	}
}

// isAdmin must be false when there is no cache — the roster needs the service
// account, and without it there is no way to resolve membership.
func TestIsAdmin_NilCacheIsNotAdmin(t *testing.T) {
	a := &App{adminGroupDN: "cn=admins,dc=example,dc=com"}
	if a.isAdmin("cn=someone,dc=example,dc=com") {
		t.Error("isAdmin must be false without a cache")
	}
}

// RequireAdmin returns 403 for an authenticated non-admin. The admit path is
// covered by TestUserIsAdmin: a DN-addressable admin cache entry cannot be
// constructed here because User.DN is not settable outside the LDAP package,
// so the full-app path can only exercise the deny side.
func TestRequireAdmin_ForbidsNonAdmin(t *testing.T) {
	app, _ := setupFullTestApp(t)

	cookies := simulatedSession(t, app)

	req := httptest.NewRequest(http.MethodGet, "/password-expiry", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for a non-admin viewer", resp.StatusCode)
	}
}

// A browser that navigates to an admin page gets the 403 page in the app
// shell with a way back, not a bare text body.
func TestRequireAdmin_BrowserGetsErrorPage(t *testing.T) {
	app, _ := setupFullTestApp(t)

	cookies := simulatedSession(t, app)

	req := httptest.NewRequest(http.MethodGet, "/password-expiry", nil)
	req.Header.Set("Accept", "text/html")
	for _, ck := range cookies {
		req.AddCookie(ck)
	}

	resp, err := app.fiber.Test(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	for _, want := range []string{"<title>Access forbidden", "This page is for administrators only.", `href="/"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("403 page lacks %q", want)
		}
	}
}

// On OpenLDAP without the memberOf overlay a user entry carries no memberOf
// values, so the admin group's own member list is the only record of the
// membership. The dev directory (dev/seed.ldif, osixia/openldap 2.6) is such
// a directory: uid=admin is a member of cn=admins but has no memberOf.
func TestIsAdmin_MemberListedOnlyInTheAdminGroup(t *testing.T) {
	const (
		adminGroup = "cn=admins,ou=groups,dc=example,dc=com"
		memberDN   = "uid=admin,ou=people,dc=example,dc=com"
		otherDN    = "uid=jdoe,ou=people,dc=example,dc=com"
		// lookalikeDN folds to sysadminDN under Unicode case folding (U+017F).
		sysadminDN  = "uid=sysadmin,ou=people,dc=example,dc=com"
		lookalikeDN = "uid=\u017fysadmin,ou=people,dc=example,dc=com"
	)

	tests := []struct {
		name        string
		configured  string
		groupDN     string
		groupMember string
		viewer      string
		want        bool
	}{
		{"listed member of the admin group", adminGroup, adminGroup, memberDN, memberDN, true},
		{"member DN differs in case", adminGroup, adminGroup, strings.ToUpper(memberDN), memberDN, true},
		{"configured group DN differs in case", strings.ToUpper(adminGroup), adminGroup, memberDN, memberDN, true},
		{"viewer not listed", adminGroup, adminGroup, memberDN, otherDN, false},
		{"listed only in another group", adminGroup, "cn=other,ou=groups,dc=example,dc=com", memberDN, memberDN, false},
		{"no admin group configured", "", adminGroup, memberDN, memberDN, false},
		{"viewer DN equal only under Unicode folding", adminGroup, adminGroup, sysadminDN, lookalikeDN, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := ldap_cache.New(nil)
			cachetest.Seed(cache,
				[]ldap.User{
					cachetest.NewUserWithDN(memberDN, "admin", "admin", true, nil),
					cachetest.NewUserWithDN(otherDN, "jdoe", "jdoe", true, nil),
					cachetest.NewUserWithDN(lookalikeDN, "lookalike", "lookalike", true, nil),
				},
				[]ldap.Group{cachetest.NewGroupWithDN(tt.groupDN, "admins", []string{tt.groupMember})},
				nil)

			a := &App{ldapCache: cache, adminGroupDN: tt.configured}
			if got := a.isAdmin(tt.viewer); got != tt.want {
				t.Errorf("isAdmin(%q) = %v, want %v", tt.viewer, got, tt.want)
			}
		})
	}
}
