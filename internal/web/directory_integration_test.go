//go:build integration

package web

// The directory browser against a real OpenLDAP. It uses the directory of the
// read-scope test: the viewer's own bind may not read the entry cn=hidden-marker
// nor the group attribute "member", while the service reader reads both, so the
// browser's use of the viewer's bind shows in what comes back.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDirectory_RealDirectoryWithTheViewersOwnBind(t *testing.T) {
	env := startScopeDirectory(t)
	app, store := setupLDAPTestApp(t, env)
	viewer := scopeViewerSession(t, store)

	get := func(cookies []*http.Cookie, route string, dn string) (int, string) {
		t.Helper()

		return scopeBody(t, app, route+"?dn="+url.QueryEscape(dn), cookies)
	}

	t.Run("the base lists its containers", func(t *testing.T) {
		status, body := get(viewer, "/directory/children", scopeBaseDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, `aria-label="ou=groups"`)
		has(t, body, `aria-label="ou=users"`)
		has(t, body, `data-kind="container"`)
		has(t, body, `aria-expanded="false"`, "containers that have children can open")
	})

	t.Run("an entry without children is a leaf where the bind may read hasSubordinates", func(t *testing.T) {
		reader := scopeSessionWith(t, store, scopeReaderDN, scopeReaderPass)

		status, body := get(reader, "/directory/children", "ou=users,"+scopeBaseDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, `aria-label="cn=viewer"`)
		has(t, body, `data-kind="user"`)
		assert.NotContains(t, body, `aria-expanded`, "hasSubordinates FALSE leaves no expand state")

		// The viewer's bind may not read that operational attribute: the entry
		// stays openable, and opening it says it is empty.
		_, body = get(viewer, "/directory/children", "ou=users,"+scopeBaseDN)
		has(t, body, `aria-label="cn=viewer"`)
		has(t, body, `aria-expanded="false"`)

		_, body = get(viewer, "/directory/children", scopeViewerDN)
		has(t, body, `data-dir-state="empty"`)
	})

	t.Run("an entry the viewer may not read is not listed and not readable", func(t *testing.T) {
		_, body := get(viewer, "/directory/children", "ou=users,"+scopeBaseDN)
		lacks(t, body, scopeHiddenCN)

		status, body := get(viewer, "/directory/entry", scopeHiddenDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, `data-dir-state="unreadable"`)
		lacks(t, body, "inetOrgPerson")

		// The service reader's bind reads it: the answer follows the bind.
		reader := scopeSessionWith(t, store, scopeReaderDN, scopeReaderPass)
		_, body = get(reader, "/directory/children", "ou=users,"+scopeBaseDN)
		has(t, body, scopeHiddenCN)
		_, body = get(reader, "/directory/entry", scopeHiddenDN)
		has(t, body, "inetOrgPerson")
	})

	t.Run("an attribute the viewer may not read is missing", func(t *testing.T) {
		status, body := get(viewer, "/directory/entry", scopeGroupDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, "groupOfNames")
		lacks(t, body, ">member<")
		lacks(t, body, scopeViewerDN, "the member values are not shown")

		reader := scopeSessionWith(t, store, scopeReaderDN, scopeReaderPass)
		_, body = get(reader, "/directory/entry", scopeGroupDN)
		has(t, body, ">member<")
	})

	t.Run("operational attributes are shown where the bind may read them, the password never", func(t *testing.T) {
		reader := scopeSessionWith(t, store, scopeReaderDN, scopeReaderPass)

		status, body := get(reader, "/directory/entry", scopeViewerDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, ">createTimestamp<")
		has(t, body, ">entryUUID<")
		lacks(t, body, scopeViewerPass)

		_, body = get(viewer, "/directory/entry", scopeViewerDN)
		lacks(t, body, scopeViewerPass)
	})

	t.Run("a DN that does not exist reads like a hidden one", func(t *testing.T) {
		status, body := get(viewer, "/directory/entry", "cn=nobody,ou=users,"+scopeBaseDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, `data-dir-state="unreadable"`)

		status, body = get(viewer, "/directory/children", "ou=nowhere,"+scopeBaseDN)
		require.Equal(t, http.StatusOK, status)
		has(t, body, `data-dir-state="unreadable"`)
	})

	t.Run("a container larger than a page lists all its entries", func(t *testing.T) {
		const count = directoryPageSize*2 + 30

		l := dialScope(t, env)
		require.NoError(t, l.Bind("cn=admin,"+scopeBaseDN, scopeAdminPass))

		bulk := "ou=bulk," + scopeBaseDN
		add := goldap.NewAddRequest(bulk, nil)
		add.Attribute("objectClass", []string{"organizationalUnit", "top"})
		add.Attribute("ou", []string{"bulk"})
		require.NoError(t, l.Add(add))

		for i := range count {
			add := goldap.NewAddRequest(fmt.Sprintf("cn=item%03d,%s", i, bulk), nil)
			add.Attribute("objectClass", []string{"device", "top"})
			add.Attribute("cn", []string{fmt.Sprintf("item%03d", i)})
			require.NoError(t, l.Add(add))
		}

		status, body := get(viewer, "/directory/children", bulk)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, count, strings.Count(body, `role="treeitem"`))
		lacks(t, body, `data-dir-state="truncated"`)
		assert.Less(t, strings.Index(body, `aria-label="cn=item000"`), strings.Index(body, `aria-label="cn=item229"`), "sorted by name")
	})
}
