package web

import (
	"context"
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/session"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// RequireAuth middleware ensures user is authenticated before accessing protected routes
// It checks for valid session and redirects unauthenticated users to login page
func (a *App) RequireAuth() fiber.Handler { return a.requireAuth(true) }

// requireSession is RequireAuth without the viewer snapshot, for a route that
// does not read it and must not wait for its (re)load.
func (a *App) requireSession() fiber.Handler { return a.requireAuth(false) }

// viewerAdmittedLocal is the c.Locals key that requireAuth sets once every
// check of the session succeeded. A guard renders outside the authentication
// it wraps, also after a refusal, so what it calls must not read the directory
// for the session without this mark.
const viewerAdmittedLocal = "viewerAdmitted"

// viewerAdmitted reports whether requireAuth let this request through.
func viewerAdmitted(c fiber.Ctx) bool {
	admitted, _ := c.Locals(viewerAdmittedLocal).(bool)

	return admitted
}

// checkViewer refuses a session whose credentials the directory rejected or
// whose account the login restriction does not admit and, unless the route
// needs only the session, loads the viewer snapshot.
func (a *App) checkViewer(c fiber.Ctx, sess *session.Session, userDN, password string, loadDirectory bool) error {
	if a.sessionRejected(sess.ID()) {
		return fiber.NewError(fiber.StatusUnauthorized, "LDAP credentials rejected, please re-login")
	}

	username, _ := sess.Get("username").(string)
	if err := a.checkSessionAccess(strings.Clone(sess.ID()), userDN, username, password); err != nil {
		return err
	}

	if !loadDirectory {
		return nil
	}

	return a.attachViewerDirectory(c, userDN, password)
}

func (a *App) requireAuth(loadDirectory bool) fiber.Handler {
	return func(c fiber.Ctx) error {
		sess, err := a.sessionStore.Get(c)
		if err != nil {
			log.Error().Err(err).Msg("failed to get session in auth middleware")

			return c.Redirect().To("/login")
		}
		defer sess.Release()

		// Check if session is fresh (no authenticated user)
		if sess.Fresh() {
			log.Debug().Str("path", c.Path()).Msg("unauthenticated access attempt, redirecting to login")

			return c.Redirect().To("/login")
		}

		// Get user DN from session
		userDN, ok := sess.Get("dn").(string)
		if !ok || userDN == "" {
			log.Warn().Msg("session exists but no user DN found, redirecting to login")

			return c.Redirect().To("/login")
		}

		// Store user DN and username in context for handlers to use
		c.Locals("userDN", userDN)
		if username, ok := sess.Get("username").(string); ok {
			c.Locals("username", username)
		}

		// Every page reads the directory with the signed-in user's own
		// credentials; it never falls back to the service account. When the
		// directory rejects the credentials, the session ends, so an old tab
		// does not bind with a stale password on every request and lock the
		// account out.
		password, _ := sess.Get("password").(string)
		if err := a.checkViewer(c, sess, userDN, password, loadDirectory); err != nil {
			return a.failViewerDirectory(c, sess, userDN, err)
		}

		c.Locals(viewerAdmittedLocal, true)

		log.Debug().
			Str("userDN", userDN).
			Str("path", c.Path()).
			Msg("authenticated user accessing protected route")

		// Each page holds what this user's bind reads, so no shared cache may
		// store it. A handler can set its own private caching.
		c.Set(fiber.HeaderCacheControl, "private, no-store")
		c.SetContext(a.featureContext(c.Context()))

		return c.Next()
	}
}

// featureContext marks the switches the templates read: read-only mode,
// the CSV export, Active Directory, the operator's directory views and a
// refused login of the service account.
func (a *App) featureContext(ctx context.Context) context.Context {
	if a.readOnlyMode {
		ctx = templates.WithReadOnlyMode(ctx)
	}
	if !a.exportDisabled {
		ctx = templates.WithExport(ctx, bodyLimit)
	}
	if a.ldapConfig.IsActiveDirectory {
		ctx = templates.WithActiveDirectory(ctx)
	}
	if len(a.directoryViews) > 0 {
		ctx = templates.WithDirectoryViews(ctx, a.directoryViewNav())
	}
	if a.ldapCache != nil {
		if lastRefresh, refused := a.ldapCache.LoginRefused(); refused {
			ctx = templates.WithRefusedLogin(ctx, lastRefresh)
		}
	}

	return ctx
}

// failViewerDirectory handles a failed directory read with the user's own
// credentials: it logs the failure, ends the session when the directory
// rejected the credentials (401), and renders the error response.
func (a *App) failViewerDirectory(c fiber.Ctx, sess *session.Session, userDN string, err error) error {
	log.Warn().Err(err).Str("userDN", userDN).Str("path", c.Path()).Msg("directory read with the user's credentials failed")

	var fiberErr *fiber.Error
	if errors.As(err, &fiberErr) && fiberErr.Code == fiber.StatusUnauthorized {
		_ = a.endSessionOnRejectedCredentials(sess)
	}

	return handle500(c, err)
}

// GetUserDN is a helper function to retrieve authenticated user DN from context
// Returns empty string if user is not authenticated
func GetUserDN(c fiber.Ctx) string {
	if userDN, ok := c.Locals("userDN").(string); ok {
		return userDN
	}

	return ""
}

// RequireUserDN is a helper function that returns user DN or handles error
// Should only be called from handlers protected by RequireAuth middleware
func RequireUserDN(c fiber.Ctx) (string, error) {
	userDN := GetUserDN(c)
	if userDN == "" {
		log.Error().Str("path", c.Path()).Msg("RequireUserDN called but no user DN in context")

		return "", fiber.NewError(fiber.StatusUnauthorized, "Authentication required")
	}

	return userDN, nil
}

// resolveViewerDN returns the authenticated viewer's DN for a protected
// route, preferring the value populated by RequireAuth into c.Locals and
// falling back to a direct session lookup (the CSRF middleware can return
// a fresh session on some code paths and drop the "dn" key).
//
// Returns (dn, handled, err):
//   - handled=true means the caller must return the returned fiber result
//     directly (session read error → 500, no DN → 303 redirect to /login).
//   - handled=false, err=nil means `dn` is populated and the handler
//     should continue.
func (a *App) resolveViewerDN(c fiber.Ctx) (string, bool, error) {
	dn := GetUserDN(c)
	if dn == "" {
		sess, err := a.sessionStore.Get(c)
		if err != nil {
			return "", true, handle500(c, err)
		}
		dn, _ = sess.Get("dn").(string)
		sess.Release()
	}

	if dn == "" {
		return "", true, c.Redirect().Status(fiber.StatusSeeOther).To("/login")
	}

	return dn, false, nil
}
