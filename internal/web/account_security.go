package web

import (
	"context"
	"errors"
	"iter"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// accountSecurityTimeout bounds the whole account security reading of one
// page view: the user entry, the password policy and the expiry lookup.
const accountSecurityTimeout = 6 * time.Second

// adNeverExpires is the value Active Directory stores in a FILETIME attribute
// for "never".
const adNeverExpires = math.MaxInt64

// fileTimeEpochSeconds is the number of seconds between 1601-01-01, the start
// of a Windows FILETIME, and 1970-01-01.
const fileTimeEpochSeconds = 11644473600

// Attributes the section reads. Constructed and operational attributes come
// back only when they are named.
var (
	adSecurityAttrs = []string{
		adComputedAttr, "badPwdCount", "badPasswordTime",
		"pwdLastSet", "msDS-UserPasswordExpiryTimeComputed",
	}
	// The lock attributes are read only to tell whether the entry shows any
	// password-policy attribute at all; AccountLockStateFor decides the lock.
	ppolicyUserAttrs = []string{
		"pwdAccountLockedTime", "pwdFailureTime", "pwdChangedTime", "pwdReset", "pwdPolicySubentry",
		"pwdStartTime", "pwdEndTime", "pwdAccountTmpLockoutEnd", "pwdLastSuccess",
	}
	ppolicyPolicyAttrs = []string{"pwdAttribute", "pwdLockout", "pwdMaxIdle", "pwdMustChange"}
)

// Row labels of the section.
const (
	labelLocked        = "Locked"
	labelFailed        = "Failed sign-in attempts"
	labelChanged       = "Last password change"
	labelMustChange    = "Password change required"
	labelExpires       = "Password expires"
	securityTimeLayout = "2006-01-02 15:04 UTC"

	adComputedAttr      = "msDS-User-Account-Control-Computed"
	msgNoAnswer         = "The directory did not answer in time."
	msgSectionNotLoaded = "The account security could not be loaded just now."
	msgSignInUnusable   = "Your sign-in could not be used to read the directory just now."
	lockedSincePrefix   = "Locked since "
	msgEntryNotReadable = "Your account cannot read this entry's security attributes."
	msgDependsOnPolicy  = "Whether the account is locked depends on the password policy. "
	msgNoLockRecorded   = "No lock recorded"
	msgNotEnforced      = "The password policy does not enforce lockout."
	msgPolicyRefHidden  = "The policy reference of the entry (pwdPolicySubentry) is not readable with your account."
	msgNoPolicy         = "The entry names no password policy. " +
		"A default policy that only the server configuration names is not visible to this page."
)

// securityClient is the part of an LDAP client the section needs: reading one
// entry, and the password expiry and the lock state of the library. *ldap.LDAP
// satisfies it.
type securityClient interface {
	entrySearcher
	PasswordExpiryFor(ctx context.Context, user *ldap.User) (ldap.PasswordExpiry, error)
	AccountLockStateFor(ctx context.Context, dn string) (ldap.AccountLockState, error)
}

// accountSecurityFor reads the account security of userDN with the signed-in
// user's own bind, never with the service account. It does not fail: when the
// bind or the read fails, every row reads Unknown and says why.
//
// The whole read (dial, bind, entry, policy, expiry) runs in one goroutine and
// the request waits for it once, until the deadline. A directory that does not
// answer gives Unknown rows and the rest of the page renders; the goroutine
// closes its client when it ends.
func (a *App) accountSecurityFor(c fiber.Ctx, userDN string) *templates.AccountSecurityVM {
	return a.accountSecurityWithin(c, userDN, 0)
}

// accountSecurityWithin is accountSecurityFor with a time limit that may only
// shorten the usual one; 0 keeps it.
func (a *App) accountSecurityWithin(c fiber.Ctx, userDN string, limit time.Duration) *templates.AccountSecurityVM {
	if !viewerAdmitted(c) {
		return unknownSecurity(msgSectionNotLoaded)
	}

	// Fiber reuses request buffers: what the worker goroutine outlives the
	// handler with must be a copy.
	userDN = strings.Clone(userDN)

	if !dnUnderBase(userDN, a.ldapConfig.BaseDN) {
		return unknownSecurity("This entry lies outside the directory base this application reads.")
	}

	sess, err := a.sessionStore.Get(c)
	if err != nil {
		log.Warn().Err(err).Msg("account security: session error")

		return unknownSecurity(msgSignInUnusable)
	}

	defer sess.Release()

	dn, _ := sess.Get("dn").(string)
	password, _ := sess.Get("password").(string)
	sessionID := strings.Clone(sess.ID())

	if dn == "" || password == "" {
		return unknownSecurity(msgSignInUnusable)
	}

	timeout := a.securityTimeout
	if timeout <= 0 {
		timeout = accountSecurityTimeout
	}

	if limit > 0 && limit < timeout {
		timeout = limit
	}

	ctx, cancel := context.WithTimeout(c.Context(), timeout)
	defer cancel()

	// At most one read per session is in flight: a second request waits for
	// the first one to end, within its own deadline.
	release, ok := a.acquireSecuritySlot(ctx, sessionID)
	if !ok {
		return unknownSecurity("Another read of this section for your session is still running.")
	}

	done := make(chan securityRead, 1)

	go func() {
		got := a.readAccountSecurity(ctx, sessionID, dn, password, userDN)
		// The rejection is published before the slot is freed, so a waiting
		// request finds it and binds no more with the rejected password.
		if got.rejected {
			a.noteRejectedSession(sessionID)
		}

		release()
		done <- got
	}()

	select {
	case got := <-done:
		if got.rejected {
			_ = a.endSessionOnRejectedCredentials(sess)

			return unknownSecurity("The directory rejected your sign-in. Sign in again to see this section.")
		}

		a.offerUnlock(c, got.vm, userDN)

		return got.vm
	case <-ctx.Done():
		// A rejection that arrives after the request ended cannot touch the
		// session safely; the worker notes it and the next request ends it.
		return unknownSecurity(msgNoAnswer)
	}
}

// acquireSecuritySlot waits until no other section read of the session is in
// flight or ctx ends. The returned release frees the slot; the read that holds
// it calls release when it ends, even after its request has given up.
func (a *App) acquireSecuritySlot(ctx context.Context, sessionID string) (release func(), ok bool) {
	for {
		// An expired request does not take a free slot.
		if ctx.Err() != nil {
			return nil, false
		}

		a.securityMu.Lock()

		busy, held := a.securityFlights[sessionID]
		if !held {
			if a.securityFlights == nil {
				a.securityFlights = map[string]chan struct{}{}
			}

			flight := make(chan struct{})
			a.securityFlights[sessionID] = flight
			a.securityMu.Unlock()

			return func() {
				a.securityMu.Lock()
				delete(a.securityFlights, sessionID)
				a.securityMu.Unlock()
				close(flight)
			}, true
		}

		a.securityMu.Unlock()

		select {
		case <-busy:
		case <-ctx.Done():
			return nil, false
		}
	}
}

// attachSecurity sets how the account security section reaches the user page
// or drawer: a placeholder that loads the section as its own fragment, so the
// page does not wait for the directory. With inline set (the no-JavaScript
// link of the placeholder) the section is read with the page instead.
func (a *App) attachSecurity(c fiber.Ctx, vm *templates.UserDrawerVM, userDN string, inline bool) {
	if inline {
		vm.Security = a.accountSecurityFor(c, userDN)

		// The page that a plain unlock form post redirects to shows its outcome
		// once.
		if outcome, found := a.takeUnlockOutcome(c, userDN); found {
			vm.Security.Result = unlockResultFor(outcome.refusal(), vm.Security)
		}

		return
	}

	vm.SecurityFragmentURL = "/account-security/" + url.PathEscape(userDN)
	vm.SecurityInlineURL = "/users/" + url.PathEscape(userDN) + "?security=inline"
}

func toAny(hs []fiber.Handler) []any {
	out := make([]any, len(hs))
	for i, h := range hs {
		out[i] = h
	}

	return out
}

// registerAccountSecurityRoute wires the section route behind auth (auth is
// the middleware the caller's route group would apply) and the guard below.
// It sits outside the protected group because the guard has to run first.
func (a *App) registerAccountSecurityRoute(r fiber.Router, auth ...fiber.Handler) {
	chain := append([]any{a.accountSecurityGuard}, toAny(auth)...)
	r.Get("/account-security/*", chain[0], append(chain[1:], a.handleAccountSecurityFragment)...)
}

// accountSecurityGuard makes every answer to the placeholder's htmx request one
// that htmx can swap: an ended session gets HX-Redirect to /login (htmx would
// otherwise follow the 303 and swap the login page into the section), and any
// other failure (directory unavailable, bad DN) gets the Unknown section with
// status 200, which htmx 2 swaps, where it drops 4xx and 5xx bodies.
func (a *App) accountSecurityGuard(c fiber.Ctx) error {
	return hxGuard(c, nil, func(int) error {
		return templates.AccountSecurityFragment(unknownSecurity(msgSectionNotLoaded)).
			Render(c.Context(), c.Response().BodyWriter())
	})
}

// hxGuard runs the rest of the chain and, for an htmx request, turns what it
// answered into something htmx swaps: HX-Redirect for an ended session, and for
// any other failure the body that refuse renders, with status 200. refuse gets
// the status of the failed answer. observe, when set, sees the status of every
// failed answer first, htmx or not. A request without htmx is left as it is.
func hxGuard(c fiber.Ctx, observe func(status int), refuse func(status int) error) error {
	err := c.Next()
	status := c.Response().StatusCode()

	var fiberErr *fiber.Error
	if errors.As(err, &fiberErr) {
		status = fiberErr.Code
	}

	if observe != nil && (err != nil || status != fiber.StatusOK) {
		observe(status)
	}

	if c.Get("HX-Request") != "true" {
		return err
	}

	switch {
	case status == fiber.StatusUnauthorized || (status >= 300 && status < 400):
		c.Response().ResetBody()
		c.Status(fiber.StatusOK)
		c.Response().Header.Del(fiber.HeaderLocation)
		c.Set("HX-Redirect", "/login")

		return nil
	case err != nil || status != fiber.StatusOK:
		c.Response().ResetBody()
		c.Status(fiber.StatusOK)
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
		c.Set(fiber.HeaderCacheControl, "no-store")

		return refuse(status)
	}

	return nil
}

// handleAccountSecurityFragment answers the htmx request of the placeholder
// with the section and the live "locked" badge. It needs no CSRF token (GET,
// read-only) and works in read-only mode; the signed-in user's own bind reads it.
func (a *App) handleAccountSecurityFragment(c fiber.Ctx) error {
	userDN, err := url.PathUnescape(c.Params("*"))
	if err != nil {
		return sendError(c, fiber.StatusBadRequest, "Invalid link", "invalid user link")
	}

	vm := a.accountSecurityFor(c, userDN)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, "no-store")

	return templates.AccountSecurityFragment(vm).Render(c.Context(), c.Response().BodyWriter())
}

// securityRead is the outcome of one read of the section. rejected is set when
// any step failed because the directory rejected the credentials.
type securityRead struct {
	vm       *templates.AccountSecurityVM
	rejected bool
}

// securityDialer opens a client bound with the signed-in user's credentials.
type securityDialer func(dn, password string) (securityClient, func(), error)

// readAccountSecurity opens the user-bound client, reads, and closes it.
func (a *App) readAccountSecurity(ctx context.Context, sessionID, dn, password, userDN string) securityRead {
	// The slot may have been won after the time was up, or after another read
	// found the credentials rejected: no bind then.
	if a.sessionRejected(sessionID) {
		return securityRead{vm: unknownSecurity("The directory rejected your sign-in. Sign in again to see this section."), rejected: true}
	}

	if ctx.Err() != nil {
		return securityRead{vm: unknownSecurity(msgNoAnswer)}
	}

	client, release := a.securityClient, func() {
		// The injected reader holds no connection to release.
	}

	if client == nil {
		dial := a.securityDial
		if dial == nil {
			dial = func(dn, password string) (securityClient, func(), error) {
				deadline, _ := ctx.Deadline()

				c, err := a.openAsUser(dn, password, connectWithin(timeLeft(deadline)))
				if err != nil {
					return nil, nil, err
				}

				return c, func() { _ = c.Close() }, nil
			}
		}

		var err error

		client, release, err = dial(dn, password)
		if err != nil {
			log.Warn().Err(err).Msg("account security: no user-bound client")

			return securityRead{
				vm:       unknownSecurity(msgSignInUnusable),
				rejected: ldap.IsAuthenticationError(err),
			}
		}
	}

	defer release()

	watch := &rejectionWatch{securityClient: client}
	// The zero time makes the rows use the clock after the reads.
	vm := buildAccountSecurity(ctx, watch, a.ldapConfig.IsActiveDirectory, userDN, time.Time{})

	return securityRead{vm: vm, rejected: watch.rejected.Load()}
}

// rejectionWatch notes when any call of the client failed because the
// directory rejected the credentials: the library opens a connection and binds
// again for each read, so a rejection can come from any step.
type rejectionWatch struct {
	securityClient
	rejected atomic.Bool
}

func (w *rejectionWatch) note(err error) {
	if err != nil && ldap.IsAuthenticationError(err) {
		w.rejected.Store(true)
	}
}

func (w *rejectionWatch) SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		for entry, err := range w.securityClient.SearchIter(ctx, req) {
			w.note(err)

			if !yield(entry, err) {
				return
			}
		}
	}
}

func (w *rejectionWatch) PasswordExpiryFor(ctx context.Context, user *ldap.User) (ldap.PasswordExpiry, error) {
	expiry, err := w.securityClient.PasswordExpiryFor(ctx, user)
	w.note(err)

	return expiry, err
}

func (w *rejectionWatch) AccountLockStateFor(ctx context.Context, dn string) (ldap.AccountLockState, error) {
	state, err := w.securityClient.AccountLockStateFor(ctx, dn)
	w.note(err)

	return state, err
}

// noteRejectedSession records that a read of the section found the credentials
// of session id rejected after its request had ended. The session ID changes
// with every sign-in, so the note cannot hit a later session, and it holds no
// credentials. It is dropped after the session lifetime if the session never
// returns.
func (a *App) noteRejectedSession(id string) {
	// The timer removes only the note it belongs to: a later rejection of the
	// same session stores a new token, which an older timer leaves alone.
	token := new(int)
	a.rejectedSessions.Store(id, token)

	lifetime := a.sessionLifetime
	if lifetime <= 0 {
		lifetime = time.Hour
	}

	time.AfterFunc(lifetime, func() { a.rejectedSessions.CompareAndDelete(id, token) })
}

// forgetRejectedSession drops the note of a session that is gone. A request
// that already waits for the slot holds a copy of the password and can still
// bind, so the note lives as long as the longest such wait: the longer of the
// security and the directory deadline.
func (a *App) forgetRejectedSession(id string) {
	grace := a.securityTimeout
	if grace <= 0 {
		grace = accountSecurityTimeout
	}

	// A directory read waits for its slot as long as its own deadline.
	directory := a.directoryTimeout
	if directory <= 0 {
		directory = directoryTimeout
	}

	grace = max(grace, directory)

	token, found := a.rejectedSessions.Load(id)
	if !found {
		return
	}

	time.AfterFunc(grace+250*time.Millisecond, func() { a.rejectedSessions.CompareAndDelete(id, token) })
}

// sessionRejected reports whether session id carries a note. The note stays
// until the session is destroyed.
func (a *App) sessionRejected(id string) bool {
	_, found := a.rejectedSessions.Load(id)

	return found
}

// buildAccountSecurity reads userDN with client and turns what the directory
// returned into the rows of the section. Active Directory is read as such; any
// other directory is read as OpenLDAP with the password policy overlay, and a
// directory that shows none of its attributes reads Unknown throughout.
func buildAccountSecurity(
	ctx context.Context, client securityClient, isAD bool, userDN string, now time.Time,
) *templates.AccountSecurityVM {
	attrs := ppolicyUserAttrs
	if isAD {
		attrs = adSecurityAttrs
	}

	entry, err := readOwnEntry(ctx, client, userDN, attrs)
	if err != nil {
		log.Warn().Err(err).Str("dn", userDN).Msg("account security: reading the entry failed")

		return unknownSecurity(readFailureReason(err))
	}

	var vm *templates.AccountSecurityVM
	if isAD {
		vm = activeDirectorySecurity(ctx, client, entry, userDN, now)
	} else {
		vm = ppolicySecurity(ctx, client, entry, userDN, now)
	}

	for _, row := range vm.Rows {
		switch {
		case row.Label == labelMustChange && row.Value == "Yes":
			vm.MustChange = true
		case row.Label == labelFailed:
			vm.Failed = row.Value
		case row.Label == labelLocked:
			vm.LockKnown = row.Level != templates.SecurityUnknown
		}
	}

	return vm
}

// readFailureReason words a failed read for the user without internals.
func readFailureReason(err error) string {
	switch {
	case errors.Is(err, errEntryNotVisible), errors.Is(err, ldap.ErrUserNotFound):
		return msgEntryNotReadable
	case errors.Is(err, ldap.ErrInvalidDN):
		return "The library cannot use the name of this account (its DN) to read its lock state."
	case errors.Is(err, context.DeadlineExceeded):
		return msgNoAnswer
	default:
		return "The directory could not be read just now."
	}
}

// unknownSecurity is a section whose rows all read Unknown, with the reason
// once above them.
func unknownSecurity(reason string) *templates.AccountSecurityVM {
	rows := make([]templates.AccountSecurityRow, 0, 5)
	for _, label := range []string{labelLocked, labelFailed, labelChanged, labelMustChange, labelExpires} {
		rows = append(rows, unknownRow(label, ""))
	}

	return &templates.AccountSecurityVM{Rows: rows, Note: reason}
}

func unknownRow(label, why string) templates.AccountSecurityRow {
	return templates.AccountSecurityRow{Label: label, Value: "Unknown", Detail: why, Level: templates.SecurityUnknown}
}

// hasValue reports whether the entry carries the attribute at all. An
// attribute the bind may not read is missing, which differs from an empty or
// zero value.
func hasValue(entry *goldap.Entry, attr string) bool {
	return len(entry.GetEqualFoldAttributeValues(attr)) > 0
}

// formatSecurityTime renders a moment in UTC.
func formatSecurityTime(t time.Time) string {
	return t.UTC().Format(securityTimeLayout)
}

// fileTimeToTime converts an Active Directory FILETIME text (100 ns since
// 1601) to a time. ok is false for an empty, zero, "never" or malformed value.
func fileTimeToTime(value string) (time.Time, bool) {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n == adNeverExpires {
		return time.Time{}, false
	}

	seconds := n/10_000_000 - fileTimeEpochSeconds
	if seconds <= 0 {
		return time.Time{}, false
	}

	return time.Unix(seconds, 0).UTC(), true
}

// activeDirectorySecurity builds the rows from an Active Directory entry.
func activeDirectorySecurity(
	ctx context.Context, client securityClient, entry *goldap.Entry, userDN string, now time.Time,
) *templates.AccountSecurityVM {
	state, stateErr := client.AccountLockStateFor(ctx, userDN)
	if stateErr != nil {
		log.Warn().Err(stateErr).Str("dn", userDN).Msg("account security: reading the lock state failed")
	}

	if now.IsZero() {
		now = time.Now()
	}

	vm := &templates.AccountSecurityVM{}

	locked := adLockedRow(state, stateErr)
	vm.Locked = locked.Level == templates.SecurityAlert
	if vm.Locked {
		vm.LockKind = state.Kind
	}

	vm.Rows = append(vm.Rows, locked, adFailedRow(entry))

	changed, required := adPasswordRows(entry)
	vm.Rows = append(vm.Rows, changed, required, adExpiryRow(ctx, client, entry, now))

	return vm
}

// adLockedRow words the Active Directory lock state that the library read
// (the lockout bit of msDS-User-Account-Control-Computed).
func adLockedRow(state ldap.AccountLockState, err error) templates.AccountSecurityRow {
	if err != nil {
		return unknownRow(labelLocked, readFailureReason(err))
	}

	switch state.Status {
	case ldap.AccountLocked:
		return lockedRow(state)
	case ldap.AccountNotLocked:
		return templates.AccountSecurityRow{Label: labelLocked, Value: "No"}
	case ldap.AccountLockUnknown:
	}

	switch state.Reason {
	case ldap.AccountLockEntryNotReadable:
		return unknownRow(labelLocked, msgEntryNotReadable)
	case ldap.AccountLockValueNotReadable:
		return unknownRow(labelLocked, "The directory returned a lock state this page cannot read.")
	default:
		return unknownRow(labelLocked, "The lock state is not readable with your account.")
	}
}

func adFailedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	if !hasValue(entry, "badPwdCount") {
		return unknownRow(labelFailed, "The count is not readable with your account.")
	}

	count, err := strconv.Atoi(entry.GetEqualFoldAttributeValue("badPwdCount"))
	if err != nil || count < 0 {
		return unknownRow(labelFailed, "The directory returned a count this page cannot read.")
	}

	if count == 0 {
		return templates.AccountSecurityRow{
			Label: labelFailed, Value: "None recorded",
			Detail: "A count of 0 is also what Active Directory reports when it has no record. The count is kept per domain controller.",
		}
	}

	row := templates.AccountSecurityRow{Label: labelFailed, Value: strconv.Itoa(count) + " recorded", Level: templates.SecurityWarn}
	if at, ok := fileTimeToTime(entry.GetEqualFoldAttributeValue("badPasswordTime")); ok {
		row.Detail = "Latest at " + formatSecurityTime(at) + "."
	}

	return row
}

func adPasswordRows(entry *goldap.Entry) (changed, required templates.AccountSecurityRow) {
	required = adMustChangeRow(entry)

	if !hasValue(entry, "pwdLastSet") {
		return unknownRow(labelChanged, "pwdLastSet is not readable with your account."), required
	}

	raw := entry.GetEqualFoldAttributeValue("pwdLastSet")
	if raw == "0" {
		return templates.AccountSecurityRow{
			Label: labelChanged, Value: "Not recorded", Detail: "pwdLastSet is 0.",
		}, required
	}

	at, ok := fileTimeToTime(raw)
	if !ok {
		return unknownRow(labelChanged, "The directory returned a time this page cannot read."), required
	}

	return templates.AccountSecurityRow{Label: labelChanged, Value: formatSecurityTime(at)}, required
}

// adExpiredBit is UF_PASSWORD_EXPIRED in msDS-User-Account-Control-
// Computed. [MS-ADTS] 3.1.1.4.5.17 sets it when none of SMARTCARD_REQUIRED,
// DONT_EXPIRE_PASSWD or the trust-account bits is set in userAccountControl and
// pwdLastSet is null or 0, or the maximum password age has passed. A pwdLastSet
// of 0 alone therefore forces no change on an account whose password does not
// expire.
const adExpiredBit = 0x800000

func adMustChangeRow(entry *goldap.Entry) templates.AccountSecurityRow {
	const attr = adComputedAttr

	if !hasValue(entry, attr) {
		return unknownRow(labelMustChange, "The computed account state is not readable with your account.")
	}

	flags, err := strconv.ParseInt(entry.GetEqualFoldAttributeValue(attr), 10, 64)
	if err != nil {
		return unknownRow(labelMustChange, "The directory returned an account state this page cannot read.")
	}

	if flags&adExpiredBit == 0 {
		return templates.AccountSecurityRow{Label: labelMustChange, Value: "No"}
	}

	return templates.AccountSecurityRow{
		Label: labelMustChange, Value: "Yes", Level: templates.SecurityWarn,
		Detail: "The password has expired or was set to be changed at the next sign-in.",
	}
}

// adExpiryRow resolves the expiry with the library's PasswordExpiryFor, which
// reads Active Directory's constructed expiry attribute and must-change flag.
func adExpiryRow(
	ctx context.Context, client securityClient, entry *goldap.Entry, now time.Time,
) templates.AccountSecurityRow {
	user := &ldap.User{
		MustChangePassword: entry.GetEqualFoldAttributeValue("pwdLastSet") == "0" && adMustChangeRow(entry).Value == "Yes",
		PasswordExpiresAt:  adExpiresAt(entry.GetEqualFoldAttributeValue("msDS-UserPasswordExpiryTimeComputed")),
	}

	expiry, err := client.PasswordExpiryFor(ctx, user)
	if err != nil {
		return unknownRow(labelExpires, "The expiry could not be worked out.")
	}

	return expiryRow(expiry, now, "No expiry is readable with your account.")
}

// adExpiresAt converts msDS-UserPasswordExpiryTimeComputed to the encoding of
// ldap.User.PasswordExpiresAt: 0 unknown, -1 never, else Unix seconds.
func adExpiresAt(value string) int64 {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}

	if n == adNeverExpires {
		return -1
	}

	if at, ok := fileTimeToTime(value); ok {
		return at.Unix()
	}

	return 0
}

// expiryRow words a resolved password expiry.
func expiryRow(expiry ldap.PasswordExpiry, now time.Time, unknownWhy string) templates.AccountSecurityRow {
	switch expiry.Status {
	case ldap.PasswordNeverExpires:
		return templates.AccountSecurityRow{Label: labelExpires, Value: "Never"}
	case ldap.PasswordMustChange:
		return templates.AccountSecurityRow{
			Label: labelExpires, Value: "Change required at next sign-in", Level: templates.SecurityWarn,
		}
	case ldap.PasswordExpires:
		row := templates.AccountSecurityRow{Label: labelExpires, Value: formatSecurityTime(expiry.At)}
		if expiry.Expired(now) {
			row.Detail = "Expired."
			row.Level = templates.SecurityWarn
		}

		return row
	case ldap.PasswordExpiryUnknown:
		return unknownRow(labelExpires, unknownWhy)
	default:
		return unknownRow(labelExpires, unknownWhy)
	}
}

// ppolicyPolicy is what the section needs from an OpenLDAP password policy.
type ppolicyPolicy struct {
	// lockout is pwdLockout. AccountLockStateFor decides the lock; the flag
	// only says whether the idle limit applies, which the library does not
	// evaluate, and words the lock row.
	lockout bool
	// mustChange is pwdMustChange: "TRUE", "FALSE", or "" when not readable.
	mustChange string
	// maxIdle is pwdMaxIdle, 0 when absent; maxIdleShown is false when the
	// policy shows none. maxIdleWhy says why the idle limit cannot be checked:
	// a value this page cannot read, or see idleLimitHidden.
	maxIdle      time.Duration
	maxIdleShown bool
	maxIdleWhy   string
	// lockoutWhy is set when pwdLockout cannot be established, in words for
	// the user. The rest of the policy stays usable.
	lockoutWhy string
}

// readPpolicy reads the policy entry named by the user. why is set when the
// policy is unusable, in words for the user. A policy entry must carry
// pwdAttribute, so a visible entry without it means the bind may not read the
// policy's attributes; reading its lockout flag as false would then claim "not
// enforced" for a policy the user simply cannot see.
func readPpolicy(ctx context.Context, client securityClient, policyDN string) (policy *ppolicyPolicy, why string) {
	if policyDN == "" {
		return nil, msgNoPolicy
	}

	entry, err := readOwnEntry(ctx, client, policyDN, ppolicyPolicyAttrs)
	if err != nil {
		log.Warn().Err(err).Str("policy_dn", policyDN).Msg("account security: reading the password policy failed")

		return nil, "The password policy could not be read with your account."
	}

	if !hasValue(entry, "pwdAttribute") {
		return nil, "The attributes of the password policy are not readable with your account."
	}

	policy = &ppolicyPolicy{mustChange: strings.ToUpper(entry.GetEqualFoldAttributeValue("pwdMustChange"))}

	policy.lockout, policy.lockoutWhy = lockoutFlag(entry)

	if raw := entry.GetEqualFoldAttributeValue("pwdMaxIdle"); raw != "" {
		policy.maxIdleShown = true

		var ok bool
		if policy.maxIdle, ok = policySeconds(raw); !ok {
			policy.maxIdleWhy = "pwdMaxIdle of the password policy has a value this page cannot read."
		}
	}

	return policy, ""
}

// lockoutFlag reads pwdLockout. An attribute the bind may not read looks the
// same as an absent one, and for slapd an absent pwdLockout means FALSE, so a
// missing pwdLockout cannot be told from a hidden one here and reads as
// unknown. A value that is not a boolean is unknown.
func lockoutFlag(entry *goldap.Entry) (lockout bool, why string) {
	switch strings.ToUpper(entry.GetEqualFoldAttributeValue("pwdLockout")) {
	case "TRUE":
		return true, ""
	case "FALSE":
		return false, ""
	case "":
		return false, "pwdLockout of the password policy is not readable with your account."
	default:
		return false, "pwdLockout of the password policy has a value this page cannot read."
	}
}

// policySeconds reads a non-negative number of seconds as a duration. A value
// that is not a number, is negative or would overflow a duration is not
// readable: a wrapped negative duration would read a held lock as ended.
func policySeconds(raw string) (time.Duration, bool) {
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds < 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0, false
	}

	return time.Duration(seconds) * time.Second, true
}

// ppolicySecurity builds the rows from an OpenLDAP entry with the password
// policy overlay.
func ppolicySecurity(
	ctx context.Context, client securityClient, entry *goldap.Entry, userDN string, now time.Time,
) *templates.AccountSecurityVM {
	known := false
	for _, attr := range ppolicyUserAttrs {
		known = known || hasValue(entry, attr)
	}

	if !known {
		return unknownSecurity("No password-policy attributes (OpenLDAP ppolicy) are visible for this account. " +
			"The directory may not use that overlay, as with eDirectory, which this page does not read, " +
			"or your account may not read them.")
	}

	policyDN := entry.GetEqualFoldAttributeValue("pwdPolicySubentry")
	policy, policyWhy := readPpolicy(ctx, client, policyDN)

	if policyDN == "" {
		// The entry shows no reference, which is not the same as having none.
		if why := hiddenWhy(ctx, client, userDN, "pwdPolicySubentry", msgPolicyRefHidden); why != "" {
			policyWhy = why
		}
	}

	state, stateErr := client.AccountLockStateFor(ctx, userDN)
	if stateErr != nil {
		log.Warn().Err(stateErr).Str("dn", userDN).Msg("account security: reading the lock state failed")
	}

	if policy != nil && policy.maxIdleWhy == "" && state.Status == ldap.AccountNotLocked && !state.LockoutNotEnforced {
		policy.maxIdleWhy = idleLimitHidden(ctx, client, entry, userDN, policy, policyDN)
	}

	expiry, expiryErr := ppolicyExpiry(ctx, client, entry, userDN)
	if expiryErr != nil {
		log.Warn().Err(expiryErr).Str("dn", userDN).Msg("account security: reading the password expiry failed")
	}

	if now.IsZero() {
		now = time.Now()
	}

	locked, kind := ppolicyLockedRow(entry, state, stateErr, policy, policyWhy, now)
	vm := &templates.AccountSecurityVM{Rows: []templates.AccountSecurityRow{
		locked, ppolicyFailedRow(entry), ppolicyChangedRow(entry), ppolicyMustChangeRow(entry, policy, policyWhy),
		ppolicyExpiryRow(expiry, expiryErr, policyWhy, now),
	}}
	vm.Locked = locked.Level == templates.SecurityAlert

	if vm.Locked {
		vm.LockKind = kind
		vm.TemporaryLockUntil = state.TemporaryUntil
	}

	return vm
}

// slapdTime reads a GeneralizedTime the way slapd's parse_time() does: the
// time-0 stamp is the epoch, and what does not parse is reported as such.
func slapdTime(raw string) (at time.Time, ok bool) {
	at, permanent, ok := parsePpolicyTime(raw)
	if !ok {
		return time.Time{}, false
	}

	if permanent {
		return time.Unix(0, 0).UTC(), true
	}

	return at, true
}

// lockedYes is a "Locked" row that reads Yes.
func lockedYes(detail string) templates.AccountSecurityRow {
	return templates.AccountSecurityRow{Label: labelLocked, Value: "Yes", Level: templates.SecurityAlert, Detail: detail}
}

func lockedNo(value, detail string) templates.AccountSecurityRow {
	return templates.AccountSecurityRow{Label: labelLocked, Value: value, Detail: detail}
}

// accountValidityRow follows the first two checks of slapd 2.6.15
// account_locked(): pwdStartTime in the future or unparsable, and pwdEndTime
// passed or unparsable, lock the account whatever the policy says. It returns
// false when neither applies.
func accountValidityRow(entry *goldap.Entry, now time.Time) (templates.AccountSecurityRow, bool) {
	if raw := entry.GetEqualFoldAttributeValue("pwdStartTime"); raw != "" {
		start, ok := slapdTime(raw)

		switch {
		case !ok:
			return lockedYes("pwdStartTime cannot be read as a time; slapd treats the account as locked."), true
		case now.Before(start):
			return lockedYes("The account is not valid before " + formatSecurityTime(start) + " (pwdStartTime)."), true
		}
	}

	if raw := entry.GetEqualFoldAttributeValue("pwdEndTime"); raw != "" {
		end, ok := slapdTime(raw)

		switch {
		case !ok:
			return lockedYes("pwdEndTime cannot be read as a time; slapd treats the account as locked."), true
		case !end.After(now):
			return lockedYes("The account was valid until " + formatSecurityTime(end) + " (pwdEndTime)."), true
		}
	}

	return templates.AccountSecurityRow{}, false
}

// idleLimitHidden is why the idle limit cannot be checked: the policy may have
// a pwdMaxIdle, or the entry a time that it counts from, which the signed-in
// user may not read. It is empty when they are readable or provably absent, and
// when the policy does not lock; slapd applies no limit to an entry without
// either time.
func idleLimitHidden(
	ctx context.Context, client securityClient, entry *goldap.Entry, userDN string, policy *ppolicyPolicy, policyDN string,
) string {
	if policy.lockoutWhy == "" && !policy.lockout {
		return ""
	}

	if !policy.maxIdleShown {
		return hiddenWhy(ctx, client, policyDN, "pwdMaxIdle", "pwdMaxIdle of the password policy is not readable with your account.")
	}

	if policy.maxIdle <= 0 {
		return ""
	}

	// In slapd's order: pwdChangedTime counts only without a pwdLastSuccess.
	for _, attr := range []string{"pwdLastSuccess", "pwdChangedTime"} {
		if entry.GetEqualFoldAttributeValue(attr) != "" {
			return ""
		}

		why := hiddenWhy(ctx, client, userDN, attr,
			attr+" of the entry is not readable with your account, so its idle limit (pwdMaxIdle) cannot be checked.")
		if why != "" {
			return why
		}
	}

	return ""
}

// hiddenWhy is empty when the entry dn provably has no attr, else why, or the
// reason when the directory could not be read.
func hiddenWhy(ctx context.Context, client entrySearcher, dn, attr, why string) string {
	absent, err := provablyAbsent(ctx, client, dn, attr)
	if err != nil {
		log.Warn().Err(err).Str("dn", dn).Str("attribute", attr).Msg("account security: checking for a hidden attribute failed")

		return readFailureReason(err)
	}

	if absent {
		return ""
	}

	return why
}

// provablyAbsent reports whether the entry dn holds no attr. A missing value
// alone proves nothing: the answer looks the same when the bind may not read
// it. The filter (!(attr=*)) matches only when the bind may search attr and
// the entry has none. It never matches for an attribute that the server does
// not define, which no entry can hold.
func provablyAbsent(ctx context.Context, client entrySearcher, dn, attr string) (bool, error) {
	matched, err := readBase(ctx, client, dn, "(!("+attr+"=*))", "1.1")
	if err != nil || matched != nil {
		return matched != nil, err
	}

	root, err := readBase(ctx, client, "", "(objectClass=*)", "subschemaSubentry")
	if err != nil || root == nil {
		return false, err
	}

	schemaDN := root.GetEqualFoldAttributeValue("subschemaSubentry")
	if schemaDN == "" {
		return false, nil
	}

	schema, err := readBase(ctx, client, schemaDN, "(objectClass=subschema)", "attributeTypes")
	if err != nil || schema == nil {
		return false, err
	}

	types := schema.GetEqualFoldAttributeValues("attributeTypes")
	defined := slices.ContainsFunc(types, func(description string) bool {
		return strings.Contains(strings.ToLower(description), "'"+strings.ToLower(attr)+"'")
	})

	return len(types) > 0 && !defined, nil
}

// readBase returns the entry dn with attr when it matches filter, or nil when
// it does not or when the bind may not see it.
func readBase(ctx context.Context, client entrySearcher, dn, filter, attr string) (*goldap.Entry, error) {
	req := goldap.NewSearchRequest(
		dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, int(ownEntryReadTimeout/time.Second), false,
		filter, []string{attr}, nil,
	)

	for entry, err := range client.SearchIter(ctx, req) {
		if err != nil && hidden(err) {
			return nil, nil //nolint:nilnil // no entry is an answer here
		}

		return entry, err
	}

	return nil, ctx.Err()
}

// idleLimitPassed reports whether the idle limit of the policy (pwdMaxIdle)
// has passed since pwdLastSuccess, or else pwdChangedTime, as in
// account_locked(). slapd applies the limit only where the database records
// last binds (SLAP_LASTBIND), which a client cannot see, so a passed limit
// never decides the row alone.
func idleLimitPassed(entry *goldap.Entry, policy *ppolicyPolicy, now time.Time) (time.Time, bool) {
	if policy.maxIdle <= 0 {
		return time.Time{}, false
	}

	raw := entry.GetEqualFoldAttributeValue("pwdLastSuccess")
	if raw == "" {
		raw = entry.GetEqualFoldAttributeValue("pwdChangedTime")
	}

	last, ok := slapdTime(raw)

	return last, ok && now.After(last.Add(policy.maxIdle))
}

// ppolicyLockedRow is the "Locked" row of an OpenLDAP entry and the kind of
// the lock it reports. It follows account_locked() of slapd 2.6.15: the
// validity window first, which locks whatever else holds; then the lock state
// of the library (pwdAccountLockedTime and pwdAccountTmpLockoutEnd under the
// policy's pwdLockout and pwdLockoutDuration); and the idle limit, which the
// library does not evaluate. Where that cannot be established the row reads
// Unknown.
func ppolicyLockedRow(
	entry *goldap.Entry, state ldap.AccountLockState, stateErr error, policy *ppolicyPolicy, policyWhy string, now time.Time,
) (templates.AccountSecurityRow, ldap.AccountLockKind) {
	if row, found := accountValidityRow(entry, now); found {
		return row, ldap.AccountLockKindNone
	}

	if stateErr != nil {
		return unknownRow(labelLocked, readFailureReason(stateErr)), ldap.AccountLockKindNone
	}

	switch state.Status {
	case ldap.AccountLocked:
		return lockedRow(state), state.Kind
	case ldap.AccountNotLocked:
	default:
		return unknownRow(labelLocked, lockRecorded(state)+ppolicyUnknownWhy(state, policy, policyWhy)), ldap.AccountLockKindNone
	}

	if state.LockoutNotEnforced {
		if recorded := lockRecorded(state); recorded != "" {
			return lockedNo("No", strings.TrimSuffix(recorded, ". ")+", but the password policy does not enforce lockout."),
				ldap.AccountLockKindNone
		}

		return lockedNo(msgNoLockRecorded, msgNotEnforced), ldap.AccountLockKindNone
	}

	if why := idleUnknown(entry, state, policy, policyWhy, now); why != "" {
		return unknownRow(labelLocked, why), ldap.AccountLockKindNone
	}

	return ppolicyNotLockedRow(state, policy, now), ldap.AccountLockKindNone
}

// ppolicyNotLockedRow words a lock state the library read as not locked: a
// stamp whose lock has not begun or has ended, or none.
func ppolicyNotLockedRow(state ldap.AccountLockState, policy *ppolicyPolicy, now time.Time) templates.AccountSecurityRow {
	switch {
	case !state.LockedAt.IsZero() && now.Before(state.LockedAt):
		return lockedNo("No", "A lock starts at "+formatSecurityTime(state.LockedAt)+".")
	case !state.LockedAt.IsZero() && !state.Until.IsZero() && !now.Before(state.Until):
		return lockedNo("No", "The lock from "+formatSecurityTime(state.LockedAt)+" ended at "+formatSecurityTime(state.Until)+".")
	case !state.LockedAt.IsZero():
		return lockedNo("No", "")
	case policy != nil && policy.lockoutWhy == "" && !policy.lockout:
		return lockedNo(msgNoLockRecorded, msgNotEnforced)
	default:
		return lockedNo(msgNoLockRecorded, "")
	}
}

// idleUnknown is why the row reads Unknown although the library found no lock:
// the idle limit of the policy (pwdMaxIdle), which locks only under pwdLockout,
// has passed or cannot be checked. It is empty when the limit does not lock.
func idleUnknown(entry *goldap.Entry, state ldap.AccountLockState, policy *ppolicyPolicy, policyWhy string, now time.Time) string {
	switch {
	case policy == nil:
		return lockRecorded(state) + msgDependsOnPolicy + policyWhy
	case policy.maxIdleWhy != "":
		return lockRecorded(state) + msgDependsOnPolicy + policy.maxIdleWhy
	case policy.maxIdle <= 0:
		return ""
	case policy.lockoutWhy != "":
		return lockRecorded(state) + msgDependsOnPolicy + policy.lockoutWhy
	case !policy.lockout:
		return ""
	}

	// A passed idle limit locks the account only where the database records
	// last binds.
	if last, passed := idleLimitPassed(entry, policy, now); passed {
		return "The idle limit of the policy (pwdMaxIdle, " + policy.maxIdle.String() + ") has passed since " +
			formatSecurityTime(last) + ". slapd applies it only where the database records last binds, which this page cannot see."
	}

	return ""
}

// policyUnreadableWhy names the setting of the password policy that this
// page, too, could not read.
func policyUnreadableWhy(policy *ppolicyPolicy, policyWhy string) string {
	switch {
	case policy == nil:
		return policyWhy
	case policy.lockoutWhy != "":
		return policy.lockoutWhy
	default:
		return "The lockout settings of the password policy are not readable with your account."
	}
}

// lockedRow words a lock that the library read as in effect. A temporary
// lockout beside a stronger lock is named too: an unlock leaves it in place.
func lockedRow(state ldap.AccountLockState) templates.AccountSecurityRow {
	detail := lockedDetail(state)

	if state.Kind != ldap.AccountLockTemporary && !state.TemporaryUntil.IsZero() {
		detail += " A temporary lock after failed sign-ins also applies until " +
			formatSecurityTime(state.TemporaryUntil) + "; an unlock does not end it."
	}

	return lockedYes(strings.TrimSpace(detail))
}

// lockedDetail words the kind of a lock in effect. For a lock with a duration
// beside a temporary lockout, Until is the later end of the two.
func lockedDetail(state ldap.AccountLockState) string {
	var detail string

	switch state.Kind {
	case ldap.AccountLockAdministrative:
		detail = "Locked until an administrator removes the lock."
	case ldap.AccountLockUntilUnlocked:
		detail = lockedSincePrefix + formatSecurityTime(state.LockedAt) + ", until an administrator removes the lock."
	case ldap.AccountLockDuration:
		detail = lockedSincePrefix + formatSecurityTime(state.LockedAt) + ". It ends by itself at " +
			formatSecurityTime(state.Until) + "."
	case ldap.AccountLockTemporary:
		if state.Until.IsZero() {
			detail = "pwdAccountTmpLockoutEnd cannot be read as a time; slapd treats the account as locked."
		} else {
			detail = "Locked after failed sign-ins until " + formatSecurityTime(state.Until) + "."
		}
	case ldap.AccountLockActiveDirectory:
		if !state.LockedAt.IsZero() {
			detail = lockedSincePrefix + formatSecurityTime(state.LockedAt) + "."
		}
	case ldap.AccountLockKindNone:
	}

	return detail
}

// lockRecorded names the lock stamp the library read, as the first sentence of
// a detail, or is empty when none is recorded.
func lockRecorded(state ldap.AccountLockState) string {
	switch {
	case state.AdministrativeLockRecorded:
		return "A lock is recorded as permanent (time 0). "
	case !state.LockedAt.IsZero():
		return "A lock is recorded at " + formatSecurityTime(state.LockedAt) + ". "
	default:
		return ""
	}
}

// ppolicyUnknownWhy words why the library could not decide the lock. The
// policy as this page read it names the setting that is not readable.
func ppolicyUnknownWhy(state ldap.AccountLockState, policy *ppolicyPolicy, policyWhy string) string {
	switch state.Reason {
	case ldap.AccountLockEntryNotReadable:
		return msgEntryNotReadable
	case ldap.AccountLockAttributeNotReadable:
		if policyWhy == msgPolicyRefHidden {
			return msgDependsOnPolicy + policyWhy
		}

		return "A lock attribute (pwdAccountLockedTime, pwdAccountTmpLockoutEnd) or the policy reference " +
			"(pwdPolicySubentry) is not readable with your account."
	case ldap.AccountLockAttributeNotDefined:
		return "The directory does not define pwdAccountLockedTime, so it has no password-policy lockout this page reads."
	case ldap.AccountLockSchemaNotReadable:
		return "The directory schema is not readable with your account, so a lock attribute without a value cannot be " +
			"told from a hidden one."
	case ldap.AccountLockNoPolicy:
		return msgDependsOnPolicy + msgNoPolicy
	case ldap.AccountLockPolicyNotReadable:
		return msgDependsOnPolicy + policyUnreadableWhy(policy, policyWhy)
	case ldap.AccountLockValueNotReadable:
		if lockRecorded(state) == "" {
			return "A lock is recorded, but its time cannot be read."
		}

		return msgDependsOnPolicy + "pwdLockoutDuration of the password policy has a value this page cannot read."
	default:
		return "The lock state could not be established."
	}
}

func ppolicyFailedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	values := entry.GetEqualFoldAttributeValues("pwdFailureTime")
	if len(values) == 0 {
		return templates.AccountSecurityRow{
			Label: labelFailed, Value: "None recorded",
			Detail: "pwdFailureTime is absent or not readable with your account.",
		}
	}

	var latest time.Time

	for _, value := range values {
		if at, permanent, ok := parsePpolicyTime(value); ok && !permanent && at.After(latest) {
			latest = at
		}
	}

	row := templates.AccountSecurityRow{
		Label: labelFailed, Value: strconv.Itoa(len(values)) + " recorded", Level: templates.SecurityWarn,
	}
	if !latest.IsZero() {
		row.Detail = "Latest at " + formatSecurityTime(latest) + "."
	}

	return row
}

func ppolicyChangedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	raw := entry.GetEqualFoldAttributeValue("pwdChangedTime")
	if raw == "" {
		return unknownRow(labelChanged, "pwdChangedTime is absent or not readable with your account.")
	}

	at, permanent, ok := parsePpolicyTime(raw)
	if !ok || permanent {
		return unknownRow(labelChanged, "The directory returned a time this page cannot read.")
	}

	return templates.AccountSecurityRow{Label: labelChanged, Value: formatSecurityTime(at)}
}

// ppolicyMustChangeRow follows slapd 2.6.15: a change is required when the
// policy has pwdMustChange TRUE and the entry has pwdReset TRUE (ppolicy.c,
// bind: ppb->pp.pwdMustChange && pwdReset matches TRUE). An absent
// pwdMustChange cannot be told from a hidden one, so it reads Unknown.
func ppolicyMustChangeRow(entry *goldap.Entry, policy *ppolicyPolicy, policyWhy string) templates.AccountSecurityRow {
	switch strings.ToUpper(entry.GetEqualFoldAttributeValue("pwdReset")) {
	case "TRUE":
	case "FALSE":
		return templates.AccountSecurityRow{Label: labelMustChange, Value: "No"}
	default:
		return templates.AccountSecurityRow{
			Label: labelMustChange, Value: "No flag recorded",
			Detail: "pwdReset is absent or not readable with your account.",
		}
	}

	switch {
	case policy == nil:
		return unknownRow(labelMustChange, "pwdReset is TRUE. Whether it applies depends on the password policy. "+policyWhy)
	case policy.mustChange == "TRUE":
		return templates.AccountSecurityRow{Label: labelMustChange, Value: "Yes", Level: templates.SecurityWarn}
	case policy.mustChange == "FALSE":
		return templates.AccountSecurityRow{
			Label: labelMustChange, Value: "No",
			Detail: "pwdReset is TRUE, but the password policy does not require a change (pwdMustChange).",
		}
	default:
		return unknownRow(labelMustChange, "pwdReset is TRUE. pwdMustChange of the password policy is not readable "+
			"with your account.")
	}
}

// ppolicyExpiry asks the library when the password expires, with what the
// entry shows of the attributes that decide it.
func ppolicyExpiry(ctx context.Context, client securityClient, entry *goldap.Entry, userDN string) (ldap.PasswordExpiry, error) {
	user := &ldap.User{
		Object:           ldap.NewObject("", userDN),
		PasswordPolicyDN: entry.GetEqualFoldAttributeValue("pwdPolicySubentry"),
	}

	if changed, permanent, ok := parsePpolicyTime(entry.GetEqualFoldAttributeValue("pwdChangedTime")); ok && !permanent {
		user.PwdChangedAt = changed.Unix()
	}

	return client.PasswordExpiryFor(ctx, user)
}

// ppolicyExpiryRow words the library's answer and, when the expiry is unknown,
// what the signed-in user may not read.
//
// policyWhy is why this page could not read the policy either; the other rows
// say it in these words.
func ppolicyExpiryRow(
	expiry ldap.PasswordExpiry, err error, policyWhy string, now time.Time,
) templates.AccountSecurityRow {
	if err != nil {
		return unknownRow(labelExpires, readFailureReason(err))
	}

	why := "No expiry is readable with your account."

	switch expiry.Reason {
	case ldap.PasswordExpiryNotReported:
		why = "pwdChangedTime is absent or not readable with your account."
	case ldap.PasswordExpiryNoPolicy:
		why = msgNoPolicy
	case ldap.PasswordExpiryPolicyNotReadable:
		why = policyWhy
		if why == "" {
			why = "The maximum age of the password policy (pwdMaxAge) is not readable with your account."
		}
	case ldap.PasswordExpiryPolicySubentryNotReadable:
		why = msgPolicyRefHidden
	case ldap.PasswordExpiryReasonNone:
	}

	return expiryRow(expiry, now, why)
}
