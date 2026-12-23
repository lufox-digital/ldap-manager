package web

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An htmx request gets its failure as a section with status 200. When the
// request was not admitted, that section must not hold anything read from the
// directory: the guards render outside the authentication they wrap.
func TestLoginRestriction_FailedCheckReadsNoAccountSecurity(t *testing.T) {
	requests := map[string]struct{ method, path string }{
		"unlock":  {http.MethodPost, "/users/unlock"},
		"section": {http.MethodGet, "/account-security/" + url.PathEscape(fxAliceDN)},
	}

	for name, r := range requests {
		t.Run(name, func(t *testing.T) {
			reader := lockedAliceFixture()
			app, cookies := securityApp(t, false, reader)
			app.loginAccess = newLoginAccess(nil, []string{accessGroupDN})
			app.loginAccess.open = func(_, _ string) (loginDirectory, func(), error) {
				return nil, nil, errors.New("connection reset")
			}

			form := url.Values{"target_dn": {fxAliceDN}}
			req := httptest.NewRequestWithContext(t.Context(), r.method, r.path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("HX-Request", "true")
			for _, c := range cookies {
				req.AddCookie(c)
			}

			resp, err := app.fiber.Test(req)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			_ = resp.Body.Close()

			assert.Empty(t, reader.requests, "no directory read before admission")
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Contains(t, string(body), "Unknown")
		})
	}
}
