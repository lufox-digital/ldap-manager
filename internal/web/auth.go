package web

// HTTP handlers and middleware for authentication and session management.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/version"
	"github.com/netresearch/ldap-manager/internal/web/templates"
)

func (a *App) logoutHandler(c fiber.Ctx) error {
	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return handle500(c, err)
	}
	defer sess.Release()

	if dn, ok := sess.Get("dn").(string); ok && dn != "" {
		a.viewerDirs.invalidate(dn)
	}

	// A note is dropped only when the session is gone; a store that cannot
	// delete it must not let the old cookie bind with a rejected password.
	id := sess.ID()

	if err := sess.Destroy(); err != nil {
		return handle500(c, err)
	}

	a.forgetRejectedSession(id)

	return c.Redirect().To("/login")
}

func (a *App) loginHandler(c fiber.Ctx) error {
	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return handle500(c, err)
	}
	defer sess.Release()

	username, password := postedCredentials(c)

	// renderLogin shows the form again with a message, the username kept
	// and the version in the footer, as on a fresh visit.
	renderLogin := func(message string) error {
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		c.SetContext(templates.WithGuestBrowsing(c.Context(), a.guests != nil))

		flashes := templates.Flashes()
		if message != "" {
			flashes = templates.Flashes(templates.ErrorFlash(message))
		}

		return templates.LoginV2(flashes, version.FormatVersion(), a.GetCSRFToken(c), username).
			Render(c.Context(), c.Response().BodyWriter())
	}

	// A submitted form with an empty field gets a message. Browsers stop
	// such a submit with the fields' required attribute; this covers
	// clients that skip that check.
	if c.Method() == fiber.MethodPost && (username == "" || password == "") {
		return renderLogin("Enter your username and password.")
	}

	if username != "" && password != "" {
		attempt, reached := a.rateLimiter.Reserve(c.IP(), username)
		if attempt == nil {
			return a.refuseTooManyAttempts(c, username, reached)
		}

		dn, refusal := a.checkSignIn(attempt, username, password)
		if refusal != "" {
			return renderLogin(refusal)
		}

		// Regenerate session ID to prevent session fixation attacks
		if err := sess.Regenerate(); err != nil {
			return handle500(c, err)
		}

		sess.Set("dn", dn)
		// Password stored in session for per-user LDAP binding.
		// Mitigated by: session-only cookies (HttpOnly, SameSite=Strict),
		// configurable session TTL, and server-side session storage.
		sess.Set("password", password)
		sess.Set("username", username)
		if err := sess.Save(); err != nil {
			return handle500(c, err)
		}

		log.Info().
			Str("username", username).
			Str("dn", dn).
			Msg("successful login")

		return c.Redirect().To("/")
	}

	return renderLogin("")
}

// postedCredentials returns the user name and the password of a POST form, in
// either encoding. They are not read from the address of the request: every web
// page can make a browser open an address, which must not count as an attempt,
// and a password there ends up in logs.
func postedCredentials(c fiber.Ctx) (username, password string) {
	if c.Method() != fiber.MethodPost {
		return "", ""
	}

	if form, err := c.MultipartForm(); err == nil {
		first := func(name string) string {
			if values := form.Value[name]; len(values) > 0 {
				return values[0]
			}

			return ""
		}

		return first("username"), first("password")
	}

	form := c.Request().PostArgs()

	return string(form.Peek("username")), string(form.Peek("password"))
}

// refuseTooManyAttempts answers an attempt that the limiter does not admit
// because of the limit reached. The password is not checked.
func (a *App) refuseTooManyAttempts(c fiber.Ctx, username string, reached limitReason) error {
	log.Warn().
		Str("username", username).
		Str("ip", c.IP()).
		Msg("sign-in refused: too many failed or running attempts")

	return sendError(c, fiber.StatusTooManyRequests, "Too many attempts", a.rateLimiter.refusal(reached))
}

// checkSignIn checks the credentials and the login restriction, and settles the
// attempt. It returns the DN of an admitted account, or the message for a
// refused one.
//
// The check does not follow the request, so an attempt whose client has gone
// is counted like any other. One that ends without an answer here counts as
// failed.
func (a *App) checkSignIn(attempt *signInAttempt, username, password string) (dn, refusal string) {
	defer attempt.Fail()

	dn, direct, err := a.authenticateUser(username, password)
	if err != nil {
		return "", a.recordFailedLogin(attempt, username, err)
	}

	// The directory accepted the credentials; the login restriction decides
	// before any session exists.
	if refusal := a.refuseLogin(attempt, dn, username, password); refusal != "" {
		return "", refusal
	}

	if direct {
		// A user with the same name may be another account, which the failed
		// attempts were for: they stay.
		attempt.Release()
	} else {
		attempt.Succeed()
	}

	return dn, ""
}

// recordFailedLogin counts a login that the directory rejected, logs it and
// returns the message for the form.
func (a *App) recordFailedLogin(attempt *signInAttempt, username string, err error) string {
	reached := attempt.Fail()

	// Log username for security audit trail - intentional per OWASP logging guidelines
	log.Warn().
		Err(err).
		Str("username", username).
		Str("ip", attempt.ip).
		Int("remaining_attempts", a.rateLimiter.GetRemainingAttempts(attempt.ip, username)).
		Msg("failed login attempt")

	if reached != limitNone {
		return a.rateLimiter.refusal(reached)
	}

	return "Invalid username or password."
}

// refuseLogin applies the login restriction to an account whose credentials the
// directory accepted. It returns the message for a refused account and "" for
// an admitted one.
//
// A refusal counts as a failed attempt; a check that could not be completed does
// not, because the block would hit everyone behind this address for a fault of
// the directory or the configuration. Neither forgets earlier failures.
func (a *App) refuseLogin(attempt *signInAttempt, dn, username, password string) string {
	err := a.checkLoginAccess(dn, username, password, nil)
	if err == nil {
		return ""
	}

	log.Warn().
		Err(err).
		Str("username", username).
		Str("dn", dn).
		Str("ip", attempt.ip).
		Msg("login refused by the login restriction")

	if errors.Is(err, errLoginNotPermitted) {
		attempt.Fail()

		return "Your account is not permitted to use LDAP Manager."
	}

	attempt.Release()

	return "Your permission to use LDAP Manager could not be checked. Please try again later."
}

// authenticateUser verifies credentials and returns the user's DN.
// Tries service account lookup first, then UPN bind (AD), then direct bind
// as fallback for non-person accounts (e.g. OpenLDAP admin). direct says that
// the fallback signed the account in.
func (a *App) authenticateUser(username, password string) (dn string, direct bool, err error) {
	var primaryAuthErr error

	if a.ldapReadonly != nil {
		// Service account available: use it to look up user and verify password
		user, err := a.ldapReadonly.CheckPasswordForSAMAccountName(username, password)
		if err == nil {
			return user.DN(), false, nil
		}
		primaryAuthErr = err
	} else {
		// No service account: authenticate via UPN bind (Active Directory)
		user, err := a.authenticateViaUPNBind(username, password)
		if err == nil {
			return user.DN(), false, nil
		}
		primaryAuthErr = err
	}

	// Primary auth failed — try direct bind as fallback for non-person accounts
	// (e.g. OpenLDAP root admin cn=admin that isn't an inetOrgPerson entry).
	dn, bindErr := a.authenticateViaDirectBind(username, password)
	if bindErr == nil {
		return dn, true, nil
	}

	// Return the original error (more informative than direct bind error)
	return "", false, primaryAuthErr
}

// authenticateViaDirectBind tries binding directly with common DN patterns.
// This handles non-person accounts like the OpenLDAP root admin (cn=admin,dc=...).
func (a *App) authenticateViaDirectBind(username, password string) (string, error) {
	// Validate username to prevent LDAP injection
	if strings.ContainsAny(username, `\@,=+"<>#;*()`) || strings.ContainsRune(username, 0) {
		return "", fmt.Errorf("invalid characters in username")
	}

	// Try common DN patterns
	candidates := []string{
		fmt.Sprintf("cn=%s,%s", username, a.ldapConfig.BaseDN),
		fmt.Sprintf("uid=%s,%s", username, a.ldapConfig.BaseDN),
	}

	for _, dn := range candidates {
		client, err := ldap.New(a.ldapConfig, dn, password, a.ldapOpts...)
		if err != nil {
			continue
		}
		_ = client.Close()

		log.Info().
			Str("username", username).
			Str("dn", dn).
			Msg("authenticated via direct bind")

		return dn, nil
	}

	return "", fmt.Errorf("direct bind failed for %s", username)
}

// authenticateViaUPNBind authenticates by binding as user@domain directly.
// Used when no service account is configured.
func (a *App) authenticateViaUPNBind(username, password string) (*ldap.User, error) {
	// Validate username to prevent LDAP injection in UPN construction.
	// Blocks LDAP DN special chars and filter metacharacters.
	if strings.ContainsAny(username, `\@,=+"<>#;*()`) || strings.ContainsRune(username, 0) {
		return nil, fmt.Errorf("invalid characters in username")
	}

	domain := domainFromBaseDN(a.ldapConfig.BaseDN)
	if domain == "" {
		return nil, fmt.Errorf("cannot derive domain from BaseDN %q: no DC components found", a.ldapConfig.BaseDN)
	}

	upn := username + "@" + domain

	// Bind as the user via UPN
	userClient, err := ldap.New(a.ldapConfig, upn, password, a.ldapOpts...)
	if err != nil {
		return nil, fmt.Errorf("UPN bind failed: %w", err)
	}
	defer func() { _ = userClient.Close() }()

	// Look up user details using the user's own connection
	user, err := userClient.FindUserBySAMAccountName(username)
	if err != nil {
		return nil, fmt.Errorf("user lookup after UPN bind: %w", err)
	}

	return user, nil
}

// domainFromBaseDN derives a DNS domain from an LDAP BaseDN.
// Example: "DC=example,DC=com" → "example.com"
func domainFromBaseDN(baseDN string) string {
	parts := strings.Split(baseDN, ",")
	domains := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		upper := strings.ToUpper(part)

		if strings.HasPrefix(upper, "DC=") {
			domains = append(domains, part[3:])
		}
	}

	return strings.Join(domains, ".")
}
