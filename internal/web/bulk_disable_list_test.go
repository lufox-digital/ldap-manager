package web

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestListPages_BulkDisableOnlyOnAD pins the flag that lets v2-bulk.js offer
// the bulk Disable action (issue #796): the users and computers list pages
// set data-bulk-disable on <main> only when the directory is Active
// Directory. Without it the toolbar shows no Disable button.
func TestListPages_BulkDisableOnlyOnAD(t *testing.T) {
	app, store := setupFullTestApp(t)
	seedDirectoryFixture(t, app)
	cookies := createAuthSession(t, app, store)

	for _, path := range []string{"/users?view=list", "/computers?view=list"} {
		t.Run(path, func(t *testing.T) {
			app.ldapConfig.IsActiveDirectory = false
			defer func() { app.ldapConfig.IsActiveDirectory = false }()

			status, body := getBody(t, app, path, cookies, nil)
			require.Equal(t, http.StatusOK, status)
			require.Contains(t, body, "data-bulk-scope=", "the list page wires the bulk toolbar")
			assert.NotContains(t, body, "data-bulk-disable", "non-AD list page must not offer Disable")

			app.ldapConfig.IsActiveDirectory = true

			_, body = getBody(t, app, path, cookies, nil)
			assert.Contains(t, body, "data-bulk-disable", "AD list page offers Disable")
		})
	}
}
