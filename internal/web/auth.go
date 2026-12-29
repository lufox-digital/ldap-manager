package web

// HTTP handlers and middleware for authentication and session management.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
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

	// A submitted form with an empty field gets a message. Browsers stop
	// such a submit with the fields' required attribute; this covers
	// clients that skip that check.
	if c.Method() == fiber.MethodPost && (username == "" || password == "") {
		return a.renderLogin(c, username, loginAnswer{fiber.StatusOK, "Enter your username and password."})
	}

	if username != "" && password != "" {
		attempt, reached := a.rateLimiter.Reserve(c.IP(), username)
		if attempt == nil {
			return a.refuseTooManyAttempts(c, username, reached)
		}

		dn, refusal := a.checkSignIn(attempt, username, password)
		if refusal.message != "" {
			return a.renderLogin(c, username, refusal)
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

	return a.renderLogin(c, username, loginAnswer{status: fiber.StatusOK})
}

// loginAnswer is what the sign-in form says about an attempt, and its status.
type loginAnswer struct {
	status  int
	message string
}

// renderLogin shows the form with the answer, the username kept and the version
// in the footer, as on a fresh visit.
func (a *App) renderLogin(c fiber.Ctx, username string, answer loginAnswer) error {
	c.Status(answer.status)
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	c.SetContext(templates.WithGuestBrowsing(c.Context(), a.guests != nil))

	flashes := templates.Flashes()
	if answer.message != "" {
		flashes = templates.Flashes(templates.ErrorFlash(answer.message))
	}

	// Without an answer of the directory the fields are not wrong.
	fieldsWrong := answer.message != "" && answer.status != fiber.StatusServiceUnavailable

	return templates.LoginV2(flashes, version.FormatVersion(), a.GetCSRFToken(c), username, fieldsWrong).
		Render(c.Context(), c.Response().BodyWriter())
}

// answerFailedLogin is the answer to a sign-in that authenticateUser did not
// admit. Only a refused user name or password counts for the limiter: without
// an answer of the directory nobody has done anything wrong, and a block would
// outlast the failure.
func (a *App) answerFailedLogin(attempt *signInAttempt, username string, err error) loginAnswer {
	if errors.Is(err, ldap.ErrSAMAccountNameDuplicated) {
		log.Error().
			Err(err).
			Str("username", username).
			Msg("nobody can sign in with this name: several entries have this user name")
	}

	switch refused := errors.Is(err, errPasswordRefused); {
	case refused && !errors.Is(err, errNoAnswer):
		return loginAnswer{fiber.StatusOK, a.recordFailedLogin(attempt, username, err)}
	case refused:
		// Something was refused and a later bind got no answer. Whether the account
		// exists is open, so the page is the one of an outage. The attempt counts,
		// or guesses would be free while the directory is busy.
		attempt.Fail()
	default:
		attempt.Release()
	}

	log.Error().
		Err(err).
		Str("username", username).
		Str("ip", attempt.ip).
		Msg("sign-in not available: the directory gave no answer about the credentials")

	return loginAnswer{
		fiber.StatusServiceUnavailable, "The sign-in is not available at the moment. Please try again later.",
	}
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
// attempt. It returns the DN of an admitted account, or the answer for a refused
// one.
//
// The check does not follow the request, so an attempt whose client has gone
// is counted like any other. One that a panic ends counts as failed.
func (a *App) checkSignIn(attempt *signInAttempt, username, password string) (dn string, refusal loginAnswer) {
	defer attempt.Fail()

	dn, direct, err := a.checkPassword(username, password)
	if err != nil {
		return "", a.answerFailedLogin(attempt, username, err)
	}

	// The directory accepted the credentials; the login restriction decides
	// before any session exists.
	if refusal := a.refuseLogin(attempt, dn, username, password); refusal.message != "" {
		return "", refusal
	}

	if direct {
		// A user with the same name may be another account, which the failed
		// attempts were for: they stay.
		attempt.Release()
	} else {
		attempt.Succeed()
	}

	return dn, loginAnswer{}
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
// directory accepted. It returns the answer for a refused account and an empty
// one for an admitted account.
//
// A refusal counts as a failed attempt; a check that could not be completed does
// not and gives 503, because the block would hit everyone behind this address
// for a fault of the directory or the configuration. Neither forgets earlier
// failures.
func (a *App) refuseLogin(attempt *signInAttempt, dn, username, password string) loginAnswer {
	err := a.checkLoginAccess(dn, username, password, nil)
	if err == nil {
		return loginAnswer{}
	}

	log.Warn().
		Err(err).
		Str("username", username).
		Str("dn", dn).
		Str("ip", attempt.ip).
		Msg("login refused by the login restriction")

	if errors.Is(err, errLoginNotPermitted) {
		attempt.Fail()

		return loginAnswer{fiber.StatusOK, "Your account is not permitted to use LDAP Manager."}
	}

	attempt.Release()

	return loginAnswer{
		fiber.StatusServiceUnavailable,
		"Your permission to use LDAP Manager could not be checked. Please try again later.",
	}
}

// errPasswordRefused marks a sign-in that failed because of the user name or
// the password. Every other error of authenticateUser means that the directory
// gave no answer about them.
var errPasswordRefused = errors.New("user name or password refused")

// credentialCheckTimeout bounds the whole password check of a sign-in, with all
// its searches and binds. A directory that goes silent would hold the attempt,
// which counts for the sign-in limit, for longer.
const credentialCheckTimeout = 30 * time.Second

// checkPassword is authenticateUser within credentialCheckTimeout.
func (a *App) checkPassword(username, password string) (dn string, direct bool, err error) {
	timeout := credentialCheckTimeout
	if a.signInTimeout > 0 {
		timeout = a.signInTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return a.authenticateUser(ctx, username, password)
}

// authenticateUser verifies credentials and returns the user's DN. The error
// matches errPasswordRefused when the user name or the password is wrong. direct
// says that the direct bind signed the account in.
//
// With a service account, that account finds the user and the password is
// checked with a bind as the user. Only after a refusal does the direct bind
// try accounts without a user entry (e.g. the OpenLDAP admin): while the
// service account does not work nothing is counted, so no password is checked.
func (a *App) authenticateUser(ctx context.Context, username, password string) (dn string, direct bool, err error) {
	if a.ldapReadonly == nil {
		return a.authenticateViaOwnBind(ctx, username, password)
	}

	if err := a.checkServiceAccount(ctx); err != nil {
		return "", false, err
	}

	user, err := a.ldapReadonly.CheckPasswordForSAMAccountNameContext(ctx, username, password)
	a.reportRefusedLogin(err)

	switch {
	case err == nil:
		return user.DN(), false, nil
	case errors.Is(err, ldap.ErrInvalidAccountName), namesNoSingleUser(err), ldap.IsAuthenticationError(err):
	default:
		return "", false, err
	}

	dn, bindErr := a.authenticateViaDirectBind(ctx, username, password)
	if bindErr == nil {
		return dn, true, nil
	}

	// A name without a user is a refusal like a wrong password, also when the
	// direct bind got no answer, or the two would differ while the directory is
	// busy.
	return "", false, fmt.Errorf("%w: %w; direct bind: %w", errPasswordRefused, err, bindErr)
}

// errServiceAccountRefused is the answer to a request that would only repeat a
// refused login of the service account.
var errServiceAccountRefused = errors.New(
	"the directory refused the login of the service account a short time ago; one request per minute tries it again")

// checkServiceAccount returns an error when a request of a user would only
// repeat a refused login of the service account. After a refusal, one request
// per minute tests the account with a new connection: one of the pool can be
// from before the refusal and then says nothing.
func (a *App) checkServiceAccount(ctx context.Context) error {
	if a.ldapCache == nil {
		return nil
	}

	if _, refused := a.ldapCache.LoginRefused(); !refused {
		return nil
	}

	limit := credentialCheckTimeout
	if deadline, ok := ctx.Deadline(); ok {
		limit = time.Until(deadline)
	}

	// The library reads 0 and less as no limit.
	if limit <= 0 {
		return context.DeadlineExceeded
	}

	return a.testServiceAccount(limit)
}

// testServiceAccount logs in as the service account and tells the cache whether
// that worked; see openServiceAccount.
func (a *App) testServiceAccount(limit time.Duration) error {
	client, err := a.openServiceAccount(limit)
	if err != nil {
		return err
	}

	_ = client.Close()

	return nil
}

// openServiceAccount logs in as the service account with a new connection,
// within limit, unless that would only repeat a refused login.
//
// Not the shared client: with an empty pool, as after a restart of the
// directory, that one waits for LDAP_POOL_ACQUIRE_TIMEOUT before it dials.
func (a *App) openServiceAccount(limit time.Duration) (*ldap.LDAP, error) {
	if a.ldapCache != nil && !a.ldapCache.TryLogin() {
		return nil, errServiceAccountRefused
	}

	client, err := ldap.New(a.ldapConfig, a.serviceDN, a.servicePassword,
		append(slices.Clone(a.ldapOpts), connectWithin(limit))...)
	if err != nil {
		a.reportRefusedLogin(err)

		return nil, err
	}

	if a.ldapCache != nil {
		a.ldapCache.LoginWorked()
	}

	return client, nil
}

// reportRefusedLogin tells the cache when err is a refused login of the service
// account.
func (a *App) reportRefusedLogin(err error) {
	if a.ldapCache != nil && err != nil {
		a.ldapCache.LoginFailed(err)
	}
}

// namesNoSingleUser reports whether a lookup failed because no entry has the
// user name, or several do. Both read like a wrong password: another answer for
// several entries would show that the name exists.
func namesNoSingleUser(err error) bool {
	return errors.Is(err, ldap.ErrUserNotFound) || errors.Is(err, ldap.ErrSAMAccountNameDuplicated)
}

// validateBindName refuses a user name that would change the meaning of the DN
// or the user@domain name it is put into.
func validateBindName(username string) error {
	if strings.ContainsAny(username, `\@,=+"<>#;*()`) || strings.ContainsRune(username, 0) {
		return fmt.Errorf("%w: invalid characters in username", errPasswordRefused)
	}

	return nil
}

// authenticateViaOwnBind signs in without a service account: as user@domain,
// which Active Directory accepts, then as an account right below the base DN.
// The error matches errPasswordRefused and errNoAnswer when one bind was refused
// and a later one got no answer.
func (a *App) authenticateViaOwnBind(
	ctx context.Context, username, password string,
) (dn string, direct bool, err error) {
	dn, upnErr := a.authenticateViaUPNBind(ctx, username, password)
	if upnErr == nil {
		return dn, false, nil
	}

	if !errors.Is(upnErr, errPasswordRefused) && !errors.Is(upnErr, errNoSuchBindName) {
		return "", false, upnErr
	}

	dn, err = a.authenticateViaDirectBind(ctx, username, password)
	if err == nil {
		return dn, true, nil
	}

	return "", false, errors.Join(upnErr, err)
}

// errNoSuchBindName means that the directory cannot sign in anybody with the
// form of the name, which says nothing about the password.
var errNoSuchBindName = errors.New("the directory takes no bind with this form of name")

// errNoAnswer means that a bind said nothing about the account: the directory
// is down, silent, busy, or it answers with an error of its own.
var errNoAnswer = errors.New("the directory gave no answer about the account")

// bindAsUser opens a client with the credentials of a user. A failure is one of
// three, and only the first two let the sign-in try the next form of the name:
//
//   - errPasswordRefused: the directory refuses the password or the account, or
//     no entry has the name (noSuchObject, which some directories answer
//     instead of invalidCredentials).
//   - errNoSuchBindName: the name is no DN (invalidDNSyntax), as directories
//     other than Active Directory answer to user@domain.
//   - errNoAnswer: everything else.
//
// Opening a client takes no context, so it gets the time that ctx has left.
func (a *App) bindAsUser(ctx context.Context, name, password string) (*ldap.LDAP, error) {
	var limit []ldap.Option
	if deadline, ok := ctx.Deadline(); ok {
		limit = append(limit, connectWithin(timeLeft(deadline)))
	}

	client, err := a.openAsUser(name, password, limit...)

	if err == nil {
		return client, nil
	}

	reason := errNoAnswer

	switch code := resultCode(err); {
	case ldap.IsAuthenticationError(err), code == int(goldap.LDAPResultNoSuchObject):
		reason = errPasswordRefused
	case code == int(goldap.LDAPResultInvalidDNSyntax):
		reason = errNoSuchBindName
	}

	return nil, fmt.Errorf("bind as %q: %w: %w", name, reason, err)
}

// authenticateViaDirectBind binds with common DN patterns right below the base
// DN. This signs in accounts without a user entry, such as the OpenLDAP root
// admin (cn=admin,dc=...). It stops at a bind that gets no answer; the error
// holds the refusals before it as well.
func (a *App) authenticateViaDirectBind(ctx context.Context, username, password string) (string, error) {
	if err := validateBindName(username); err != nil {
		return "", err
	}

	candidates := []string{
		fmt.Sprintf("cn=%s,%s", username, a.ldapConfig.BaseDN),
		fmt.Sprintf("uid=%s,%s", username, a.ldapConfig.BaseDN),
	}

	var failed []error

	for _, dn := range candidates {
		client, err := a.bindAsUser(ctx, dn, password)
		if err != nil {
			failed = append(failed, err)

			if errors.Is(err, errNoAnswer) {
				break
			}

			continue
		}
		_ = client.Close()

		log.Info().
			Str("username", username).
			Str("dn", dn).
			Msg("authenticated via direct bind")

		return dn, nil
	}

	return "", errors.Join(failed...)
}

// authenticateViaUPNBind binds as user@domain and returns the DN of the user.
// Used when no service account is configured.
func (a *App) authenticateViaUPNBind(ctx context.Context, username, password string) (string, error) {
	if err := validateBindName(username); err != nil {
		return "", err
	}

	domain := domainFromBaseDN(a.ldapConfig.BaseDN)
	if domain == "" {
		return "", fmt.Errorf("%w: cannot derive domain from BaseDN %q: no DC components found",
			errNoSuchBindName, a.ldapConfig.BaseDN)
	}

	client, err := a.bindAsUser(ctx, username+"@"+domain, password)
	if err != nil {
		return "", err
	}
	defer func() { _ = client.Close() }()

	// Look up user details using the user's own connection
	user, err := client.FindUserBySAMAccountNameContext(ctx, username)
	if namesNoSingleUser(err) {
		return "", fmt.Errorf("%w: user lookup after UPN bind: %w", errPasswordRefused, err)
	}

	if err != nil {
		return "", fmt.Errorf("user lookup after UPN bind: %w", err)
	}

	return user.DN(), nil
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
