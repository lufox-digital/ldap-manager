package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// unlockTimeout bounds the reads and the write of one unlock request.
const unlockTimeout = 10 * time.Second

// goldapClientErrorMin is the lowest result code that go-ldap invents on the
// client side (ErrorNetwork is 200); the codes of a server stay below it.
const goldapClientErrorMin = 200

// unlockHandledKey marks a request that reached the unlock handler: the
// handler logs it, the guard does not.
const unlockHandledKey = "unlockHandled"

// unlockLimit is the time one unlock request may take.
func (a *App) unlockLimit() time.Duration {
	if a.unlockWriteTimeout > 0 {
		return a.unlockWriteTimeout
	}

	return unlockTimeout
}

// Texts that several refusals share.
const (
	nothingSentText  = "so nothing was sent to the directory."
	notUnlockedTitle = "Not unlocked."
	unlockSentTitle  = "Unlock sent."
)

// Result tokens of an unlock request. They are the only outcome text of the
// log line: an error text can carry attribute values.
const (
	unlockOK               = "unlocked"
	unlockRefusedGroup     = "refused_not_in_unlock_group"
	unlockGroupUnchecked   = "refused_unlock_group_not_checkable"
	unlockRefusedPriv      = "refused_privileged_target"
	unlockTargetUnreadable = "refused_target_not_readable"
	unlockRefusedDir       = "refused_by_directory"
	unlockAdminLock        = "refused_administrative_lock"
	unlockUnsupported      = "refused_not_supported"
	unlockNotFound         = "refused_target_not_found"
	unlockUnavailable      = "refused_server_unavailable"
	unlockTimedOut         = "outcome_unknown_timeout"
	unlockConnectionLost   = "outcome_unknown_connection"
	unlockNotLocked        = "refused_not_locked"
	unlockStateUnreadable  = "refused_state_not_readable"
	unlockFailed           = "failed"
	unlockBadRequest       = "rejected_bad_request"
	unlockInvalidDN        = "refused_invalid_dn"
	unlockRefusedCSRF      = "refused_csrf"
	unlockRefusedReadOnly  = "refused_read_only"
	unlockRefusedSession   = "refused_session"
)

// unlockFinalReadFloor is the least time the read after the write gets, so
// that the page shows a state even when the write used the whole limit.
const unlockFinalReadFloor = 2 * time.Second

// timeLeft is the time until deadline, at least a millisecond.
func timeLeft(deadline time.Time) time.Duration {
	return max(time.Until(deadline), time.Millisecond)
}

// outcomeUnknown reports that the directory may have applied the unlock.
func (r *unlockRefusal) outcomeUnknown() bool {
	return r.result == unlockTimedOut || r.result == unlockConnectionLost
}

// adminLockText is the user text for a lock that an administrator set on
// purpose.
const adminLockText = "An administrator set this lock on purpose. LDAP Manager does not remove it; a directory administrator does."

// unlockClient is the part of the signed-in user's own LDAP client that an
// unlock needs. *ldap.LDAP satisfies it.
type unlockClient interface {
	entrySearcher
	UnlockUserContext(ctx context.Context, dn string) error
}

// unlockRefusal is why an unlock was not attempted or did not happen.
type unlockRefusal struct {
	result  string
	message string
}

// logUnlock writes the audit line of an unlock request: who acted, on which
// account, what was asked and how it ended. It carries no password and no
// attribute value; ldapResult is the numeric result code of a directory
// error, 0 when there is none.
func logUnlock(actor, target, result string, ldapResult uint16) {
	event := log.Info()
	if result != unlockOK {
		event = log.Warn()
	}

	event = event.
		Str("event", "account_unlock").
		Str("actor", actor).
		Str("target", target).
		Str("action", "unlock").
		Str("result", result)
	if ldapResult != 0 {
		event = event.Uint16("ldap_result", ldapResult)
	}

	event.Msg("account unlock")
}

// handleUnlock unlocks one account with the signed-in user's own bind. The
// directory decides: a refusal is shown to the user and never retried with the
// service account, which this handler does not touch. Before the write it
// applies the two rules of the application: the optional unlock group, and
// the privileged target, judged by what the acting user's own bind reads.
//
// The answer is the account security section read again, with the outcome
// above it: the fragment for htmx, the full user page otherwise.
func (a *App) handleUnlock(c fiber.Ctx) error {
	// One limit for the reads before the write, the write and the dial; the
	// guard does not log a request that got this far.
	deadline := time.Now().Add(a.unlockLimit())
	actor := GetUserDN(c)

	c.Locals(unlockHandledKey, true)

	targets := collectTargetDNs(c)
	if len(targets) != 1 {
		logUnlock(actor, "", unlockBadRequest, 0)

		return sendError(c, fiber.StatusBadRequest, "One account per request", "Unlock takes exactly one account.")
	}

	target := strings.Clone(targets[0])
	if validateEntryDN(target) != nil || !dnUnderBase(target, a.ldapConfig.BaseDN) {
		logUnlock(actor, "", unlockBadRequest, 0)

		return sendError(c, fiber.StatusBadRequest, "Invalid account", "The account to unlock is not a valid entry of this directory.")
	}

	refusal, status := a.unlockAccount(c, actor, target, deadline)
	if status == fiber.StatusUnauthorized {
		return fiber.NewError(fiber.StatusUnauthorized, refusal.message)
	}

	return a.respondToUnlock(c, target, refusal, deadline)
}

// unlockAccount runs the checks and the write. A nil refusal means the
// directory accepted the unlock. The status is the one a request without
// htmx gets.
func (a *App) unlockAccount(c fiber.Ctx, actor, target string, deadline time.Time) (*unlockRefusal, int) {
	if allowed, checked := a.unlockGroupAllows(actor); !allowed {
		if !checked {
			logUnlock(actor, target, unlockGroupUnchecked, 0)

			return &unlockRefusal{unlockGroupUnchecked, "Unlocking is limited to the members of a configured group, " +
				"and your membership cannot be checked right now."}, fiber.StatusForbidden
		}

		logUnlock(actor, target, unlockRefusedGroup, 0)

		return &unlockRefusal{unlockRefusedGroup, "Unlocking is limited to the members of a configured group, " +
			"and your account is not one of them."}, fiber.StatusForbidden
	}

	client, closeClient, err := a.unlockClientFor(c, deadline)
	if err != nil {
		logUnlock(actor, target, unlockFailed, 0)

		// An ended or rejected sign-in goes to the sign-in page: the handler
		// turns this status into the 401 that handle500 and hxGuard redirect.
		var fiberErr *fiber.Error
		if errors.As(err, &fiberErr) && fiberErr.Code == fiber.StatusUnauthorized {
			return &unlockRefusal{unlockFailed, "Your sign-in has ended."}, fiber.StatusUnauthorized
		}

		return &unlockRefusal{unlockFailed, "Your sign-in could not be used to reach the directory just now."}, fiber.StatusServiceUnavailable
	}

	// The write may outlive the request: its worker then closes the client.
	closeHere := true

	defer func() {
		if closeHere {
			closeClient()
		}
	}()

	ctx, cancel := context.WithDeadline(c.Context(), deadline)
	defer cancel()

	if refusal := a.privilegedTargetRefusal(ctx, client, actor, target); refusal != nil {
		logUnlock(actor, target, refusal.result, 0)

		return refusal, fiber.StatusForbidden
	}

	if refusal := a.unlockableLockRefusal(c, target, deadline); refusal != nil {
		logUnlock(actor, target, refusal.result, 0)

		return refusal, fiber.StatusForbidden
	}

	closeHere = false

	err = a.writeUnlock(client, closeClient, target, deadline)
	if err == nil {
		logUnlock(actor, target, unlockOK, 0)

		return nil, fiber.StatusOK
	}

	refusal, code := classifyUnlockError(err)
	logUnlock(actor, target, refusal.result, code)

	status := fiber.StatusForbidden
	if refusal.result == unlockFailed || refusal.outcomeUnknown() {
		status = fiber.StatusBadGateway
	}

	return refusal, status
}

// writeUnlock sends the unlock and waits for the answer until the time limit.
// The library checks the context only before it sends the Modify, so the write
// runs in a worker that the request stops waiting for at the deadline; the
// outcome is then unknown. The worker closes the client when the write ends.
// Its context does not come from the request, which Fiber reuses.
func (a *App) writeUnlock(client unlockClient, closeClient func(), target string, deadline time.Time) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	// The caller cancels, after the select: a worker that cancelled right
	// after its answer would make both channels ready, and select picks one
	// at random.
	defer cancel()

	done := make(chan error, 1)

	go func() {
		defer closeClient()

		done <- client.UnlockUserContext(ctx, target)
	}()

	return awaitUnlock(ctx, done)
}

// awaitUnlock waits for the answer of the write or the end of its context. An
// answer that is there when the context has ended counts: select picks at
// random between two ready channels. Only an ended deadline is a timeout.
func awaitUnlock(ctx context.Context, done <-chan error) error {
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		select {
		case err := <-done:
			return err
		default:
			return ctx.Err()
		}
	}
}

// unlockLifts reports whether the library's UnlockUser removes a lock of
// kind. It leaves a temporary lockout and an administrative lock in place.
func unlockLifts(kind ldap.AccountLockKind) bool {
	switch kind {
	case ldap.AccountLockDuration, ldap.AccountLockUntilUnlocked, ldap.AccountLockActiveDirectory:
		return true
	case ldap.AccountLockKindNone, ldap.AccountLockTemporary, ldap.AccountLockAdministrative:
		return false
	default:
		return false
	}
}

// unlockableLockRefusal sends only a lock the section reads as removable to
// the directory, the same test that offers the button. A request for an
// account that does not read as locked would change nothing, and the log must
// not call it an unlock.
func (a *App) unlockableLockRefusal(c fiber.Ctx, target string, deadline time.Time) *unlockRefusal {
	vm := a.accountSecurityWithin(c, target, timeLeft(deadline))

	switch {
	case vm.Locked && unlockLifts(vm.LockKind):
		return nil
	case vm.Locked && vm.LockKind == ldap.AccountLockAdministrative:
		return &unlockRefusal{unlockAdminLock, adminLockText}
	case !vm.LockKnown:
		return &unlockRefusal{unlockStateUnreadable, "The lock state of this account could not be read just now, " +
			nothingSentText}
	default:
		return &unlockRefusal{unlockNotLocked, "Your account does not read this account as locked by a lock that can be removed here, " +
			nothingSentText}
	}
}

// unlockClientFor opens the client of the signed-in user. Tests inject one.
func (a *App) unlockClientFor(c fiber.Ctx, deadline time.Time) (unlockClient, func(), error) {
	if a.unlockOpen != nil {
		return a.unlockOpen(c)
	}

	if a.unlockClient != nil {
		if closer, ok := a.unlockClient.(io.Closer); ok {
			return a.unlockClient, func() { _ = closer.Close() }, nil
		}

		return a.unlockClient, func() {
			// A client that does not implement io.Closer has nothing to close.
		}, nil
	}

	// The dial (connect and TLS handshake) ends with the time limit of the
	// request. The bind inside ldap.New has no limit of its own, as in the
	// section read.
	client, err := a.getUserLDAPWith(c, ldap.WithTimeout(timeLeft(deadline), 0))
	if err != nil {
		return nil, nil, err
	}

	return client, func() { _ = client.Close() }, nil
}

// unlockGroupAllows reports whether the unlock group lets actor unlock.
// Without a configured group everyone the directory allows may. checked is
// false when the group is set but the membership cannot be read: the cache of
// the service account is the only record, and without it the unlock is
// refused.
func (a *App) unlockGroupAllows(actor string) (allowed, checked bool) {
	if a.unlockGroupDN == "" {
		return true, true
	}

	// The actor's own memberOf counts, as in the admin check: the cache holds
	// no group that is only a groupOfUniqueNames, and a group's cached list is
	// read from "member" alone.
	if a.ldapCache != nil {
		if user, err := a.ldapCache.FindUserByDN(actor); err == nil && user != nil && user.IsMemberOf(a.unlockGroupDN) {
			return true, true
		}
	}

	group, found := a.cachedGroup(a.unlockGroupDN)
	if !found {
		return false, false
	}

	return groupMembership(group, actor)
}

// groupMembership decides from one snapshot of the group: the actor is listed,
// or is not and the list shows members. A list without any member may only look
// empty because it is read from "member" alone: without the actor's memberOf
// naming the group, the membership cannot be told.
func groupMembership(group *ldap.Group, actor string) (allowed, checked bool) {
	for _, m := range group.Members {
		if equalFoldASCII(m, actor) {
			return true, true
		}
	}

	return false, len(group.Members) > 0
}

// privilegedTargetRefusal refuses an unlock of a privileged account unless
// the acting user is an administrator. Privileged means adminCount=1 on
// Active Directory, or a member of the admin group, both as the acting user's
// own bind reads them: what that bind cannot see does not count, and a refusal
// never rests on the service account's cache about the target.
func (a *App) privilegedTargetRefusal(ctx context.Context, client entrySearcher, actor, target string) *unlockRefusal {
	attrs := []string{"memberOf"}
	if a.ldapConfig.IsActiveDirectory {
		attrs = append(attrs, "adminCount")
	}

	entry, err := readOwnEntry(ctx, client, target, attrs)
	if err != nil {
		return &unlockRefusal{unlockTargetUnreadable, "Your account cannot read this account, so the unlock was not attempted."}
	}

	// An administrator may unlock either way and needs none of the reads below.
	if a.resolveAdminCheck()(actor) {
		return nil
	}

	memberOf := entry.GetEqualFoldAttributeValues("memberOf")
	adminCount := entry.GetEqualFoldAttributeValue("adminCount")

	// A privileged target needs an administrator, so what the acting user's
	// bind cannot read counts against the unlock, not for it.
	if a.ldapConfig.IsActiveDirectory && len(memberOf) == 0 && adminCount == "" {
		return &unlockRefusal{unlockTargetUnreadable, hiddenPrivilegeText}
	}

	privileged := adminCount == "1"

	if a.adminGroupDN != "" && !privileged {
		var refusal *unlockRefusal

		if privileged, refusal = a.adminGroupMembership(ctx, client, memberOf, target); refusal != nil {
			return refusal
		}
	}

	if privileged {
		return &unlockRefusal{unlockRefusedPriv, "This account is privileged. Only administrators may unlock it here."}
	}

	return nil
}

// adminGroupMembership reports whether the target is a member of the admin
// group, by its memberOf or by the group entry. A refusal is returned when the
// acting user's bind cannot tell.
func (a *App) adminGroupMembership(ctx context.Context, client entrySearcher, memberOf []string, target string) (bool, *unlockRefusal) {
	for _, group := range memberOf {
		if sameDN(group, a.adminGroupDN) {
			return true, nil
		}
	}

	listed, readable, err := listedInGroup(ctx, client, a.adminGroupDN, target)

	switch {
	case err != nil:
		return false, &unlockRefusal{
			unlockTargetUnreadable,
			"The group membership of this account cannot be checked right now, so the unlock was not attempted.",
		}
	case !readable:
		return false, &unlockRefusal{unlockTargetUnreadable, hiddenPrivilegeText}
	}

	return listed, nil
}

// hiddenPrivilegeText is the refusal when the acting user's bind cannot read
// what decides whether the target is privileged.
const hiddenPrivilegeText = "Your account cannot read whether this account is privileged, so the unlock was not attempted. " +
	"Only an administrator may unlock an account whose privilege cannot be read."

// listedInGroup reports whether the group lists member, with the caller's own
// bind. The group entry is read with its member and uniqueMember values, and
// the member counts as listed when a value names it (compared here, DN
// normalised and case-insensitive, without the optional #bitstring of a
// uniqueMember) or when the server says so to a search for the member on the
// entry, because the comparison here can differ from the server's
// distinguishedNameMatch. A list that Active Directory answers in ranges is read
// completely, and a failed range read is an error. A value-level access rule that
// hides single values is not detected: the filter then finds nothing either.
//
// readable is false when the bind cannot tell: the entry is not visible,
// access is denied, the entry comes back without either attribute (which is how
// a directory shows a list that its access rules hide; an empty group has none
// either), or the server's own answer fails or is refused.
func listedInGroup(ctx context.Context, client entrySearcher, groupDN, member string) (listed, readable bool, err error) {
	entry, err := readOwnEntry(ctx, client, groupDN, []string{"member", "uniqueMember"})
	if err != nil {
		if errors.Is(err, errEntryNotVisible) || goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) ||
			goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights) {
			return false, false, nil
		}

		return false, false, err
	}

	seen := false

	for _, attr := range entry.Attributes {
		base, _, _ := strings.Cut(attr.Name, ";")
		if !strings.EqualFold(base, "member") && !strings.EqualFold(base, "uniqueMember") {
			continue
		}

		seen = true

		for _, value := range attr.Values {
			if sameDN(uniqueMemberDN(value), member) {
				return true, true, nil
			}
		}
	}

	if !seen {
		return false, false, nil
	}

	listed, err = listedByFilter(ctx, client, groupDN, member)
	if err != nil {
		if goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) ||
			goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights) {
			return false, false, nil
		}

		return false, false, err
	}

	return listed, true, nil
}

// uniqueMemberSuffix is the optional "#'0101'B" that RFC 4519 allows after the
// DN in a uniqueMember value.
var uniqueMemberSuffix = regexp.MustCompile(`#'[01]*'B$`)

// uniqueMemberDN is value without the optional unique identifier of a
// uniqueMember.
func uniqueMemberDN(value string) string {
	return uniqueMemberSuffix.ReplaceAllString(value, "")
}

// listedByFilter asks the directory whether the group entry lists member, as a
// filter on the entry. false also covers a member list that the bind may not
// read; a caller that must tell the two apart reads the entry first.
func listedByFilter(ctx context.Context, client entrySearcher, groupDN, member string) (bool, error) {
	escaped := goldap.EscapeFilter(member)
	req := goldap.NewSearchRequest(
		groupDN, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		1, int(ownEntryReadTimeout/time.Second), false,
		"(|(member="+escaped+")(uniqueMember="+escaped+"))", []string{"1.1"}, nil,
	)

	found := false

	for _, err := range client.SearchIter(ctx, req) {
		if err != nil {
			return false, err
		}

		found = true
	}

	return found, nil
}

// classifyUnlockError turns the error of the library into a refusal for the
// user and the LDAP result code for the log. The user text never carries the
// error text: it can hold attribute values.
func classifyUnlockError(err error) (*unlockRefusal, uint16) {
	var ldapErr *goldap.Error

	// The library wraps a go-ldap error and, for the codes 3, 32, 34, 49, 52
	// and 81, replaces it with a sentinel, so errors.As alone finds no code.
	code := uint16(0)

	switch lib := ldap.GetLDAPResultCode(err); {
	case lib > 0 && lib < 1<<16:
		code = uint16(lib)
	case errors.As(err, &ldapErr):
		code = ldapErr.ResultCode
	}

	switch {
	case errors.Is(err, ldap.ErrAccountAdministrativelyLocked):
		return &unlockRefusal{unlockAdminLock, adminLockText}, code
	case errors.Is(err, ldap.ErrInvalidDN):
		return &unlockRefusal{unlockInvalidDN, "The library cannot use the name of this account (its DN) for an unlock, " +
			nothingSentText}, code
	case errors.Is(err, ldap.ErrUnlockNotSupported):
		return &unlockRefusal{unlockUnsupported, "This directory does not support unlocking accounts from here."}, code
	case errors.Is(err, ldap.ErrUserNotFound), errors.Is(err, ldap.ErrObjectNotFound):
		return &unlockRefusal{unlockNotFound, "The account was not found, or your account cannot read it."}, code
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ldap.ErrContextDeadlineExceeded):
		return &unlockRefusal{unlockTimedOut, "The directory did not answer in time. The unlock may still have been applied; " +
			"the state read afterwards is shown below."}, code
	case errors.Is(err, ldap.ErrServerUnavailable):
		return &unlockRefusal{unlockUnavailable, "The directory is not available. The unlock was not applied."}, code
	case code >= goldapClientErrorMin, errors.Is(err, ldap.ErrConnectionFailed):
		// go-ldap's own codes (network, filter, packet and so on) are not
		// answers of the server: the unlock may have been applied.
		return &unlockRefusal{unlockConnectionLost, "The connection to the directory failed. The unlock may still have been applied; " +
			"the state read afterwards is shown below."}, code
	case code == goldap.LDAPResultInsufficientAccessRights:
		return &unlockRefusal{unlockRefusedDir, "The directory refused the unlock for your account. " +
			"Your account may not change the lock of this account."}, code
	case code != 0:
		return &unlockRefusal{unlockRefusedDir, "The directory refused the unlock."}, code
	default:
		return &unlockRefusal{unlockFailed, "The unlock failed."}, code
	}
}

// respondToUnlock answers an htmx request with the section read again with the
// user's own bind and the outcome above it, always with status 200, because
// htmx drops the body of an error status. A plain form post is answered with a
// redirect to the user page and the outcome kept once in the session, so that
// a reload of the page does not send the unlock again.
func (a *App) respondToUnlock(c fiber.Ctx, target string, refusal *unlockRefusal, deadline time.Time) error {
	if c.Get("HX-Request") != "true" {
		a.setUnlockOutcome(c, target, refusal)

		return c.Redirect().Status(fiber.StatusSeeOther).To("/users/" + url.PathEscape(target) + "?security=inline")
	}

	// The state is shown even when the write used the whole limit.
	vm := a.accountSecurityWithin(c, target, max(time.Until(deadline), unlockFinalReadFloor))
	vm.Result = unlockResultFor(refusal, vm)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, "no-store")

	return templates.AccountSecurityFragment(vm).Render(c.Context(), c.Response().BodyWriter())
}

// unlockOutcomeKey is the session key of the outcome of a plain form post. Like
// the flash message it is shown once, by the next page of the account.
const unlockOutcomeKey = "unlock_outcome"

// unlockOutcome is what the session keeps of a finished unlock request. The
// text of the result is made when it is shown, from the state read then.
type unlockOutcome struct {
	Target  string `json:"target"`
	Refused bool   `json:"refused"`
	Result  string `json:"result"`
	Message string `json:"message"`
}

// setUnlockOutcome keeps the outcome for the page the request redirects to. A
// failure is logged and costs only the message: the page shows the state.
func (a *App) setUnlockOutcome(c fiber.Ctx, target string, refusal *unlockRefusal) {
	outcome := unlockOutcome{Target: target}
	if refusal != nil {
		outcome.Refused, outcome.Result, outcome.Message = true, refusal.result, refusal.message
	}

	raw, err := json.Marshal(outcome)
	if err != nil {
		log.Warn().Err(err).Msg("unlock outcome: marshal failed")

		return
	}

	sess, err := a.sessionStore.Get(c)
	if err != nil {
		log.Warn().Err(err).Msg("unlock outcome: session.Get failed")

		return
	}
	defer sess.Release()

	sess.Set(unlockOutcomeKey, string(raw))

	if err := sess.Save(); err != nil {
		log.Warn().Err(err).Msg("unlock outcome: session.Save failed")
	}
}

// takeUnlockOutcome returns the kept outcome of this account and forgets it. An
// outcome of another account is neither shown nor forgotten.
func (a *App) takeUnlockOutcome(c fiber.Ctx, target string) (outcome unlockOutcome, found bool) {
	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return unlockOutcome{}, false
	}
	defer sess.Release()

	raw, ok := sess.Get(unlockOutcomeKey).(string)
	if !ok {
		return unlockOutcome{}, false
	}

	forget := func() {
		sess.Delete(unlockOutcomeKey)

		if err := sess.Save(); err != nil {
			log.Warn().Err(err).Msg("unlock outcome: session.Save after Delete failed")
		}
	}

	if err := json.Unmarshal([]byte(raw), &outcome); err != nil {
		forget()

		return unlockOutcome{}, false
	}

	// The outcome of another account stays for the page it belongs to, which
	// another tab may not have loaded yet.
	if !sameDN(outcome.Target, target) {
		return unlockOutcome{}, false
	}

	forget()

	return outcome, true
}

// refusal is the outcome as the refusal it was made from, nil for an unlock
// the directory accepted.
func (o unlockOutcome) refusal() *unlockRefusal {
	if !o.Refused {
		return nil
	}

	return &unlockRefusal{result: o.Result, message: o.Message}
}

// unlockResultFor words the outcome for the section. After an accepted unlock
// it says what the read afterwards shows, so the text never claims more than
// the directory answered.
func unlockResultFor(refusal *unlockRefusal, vm *templates.AccountSecurityVM) *templates.UnlockResult {
	switch {
	case refusal != nil && refusal.outcomeUnknown():
		return &templates.UnlockResult{Title: "Outcome unknown.", Message: refusal.message, Refused: true}
	case refusal != nil:
		return &templates.UnlockResult{Title: notUnlockedTitle, Message: refusal.message, Refused: true}
	case vm.Locked && vm.LockKind == ldap.AccountLockTemporary:
		// The form is offered only for a lock the unlock removes, so a
		// temporary lockout that remains is one the unlock leaves in place.
		return &templates.UnlockResult{Title: unlockSentTitle, Message: temporaryLockRemains(vm.TemporaryLockUntil)}
	case vm.Locked:
		return &templates.UnlockResult{
			Title: notUnlockedTitle,
			Message: "The directory accepted the request, but the account still reads as locked in the state read afterwards. " +
				"Another lock may apply, or the server that answered has not seen the change yet.",
			Refused: true,
		}
	case !vm.LockKnown:
		return &templates.UnlockResult{
			Title:   unlockSentTitle,
			Message: "The directory accepted the request, but the state could not be read afterwards.",
		}
	}

	return &templates.UnlockResult{
		Title:   unlockSentTitle,
		Message: "The directory accepted the request. The state read afterwards is shown below.",
	}
}

// temporaryLockRemains words an accepted unlock after which a temporary lockout
// after failed sign-ins still applies.
func temporaryLockRemains(until time.Time) string {
	if until.IsZero() {
		return "The directory accepted the request. A temporary lock after failed sign-ins still applies and ends by itself."
	}

	return "The directory accepted the request. The temporary lock after failed sign-ins lasts until " +
		formatSecurityTime(until) + " and ends by itself."
}

// offerUnlock adds the unlock form to a section that shows a lock the unlock
// removes. Read-only mode offers none. The group and privilege rules are
// applied when the form is sent, so a refusal can say why.
func (a *App) offerUnlock(c fiber.Ctx, vm *templates.AccountSecurityVM, userDN string) {
	if a.readOnlyMode || vm == nil || !vm.Locked || !unlockLifts(vm.LockKind) {
		return
	}

	// The library refuses a DN that its own check rejects, whatever go-ldap
	// parses; a form for such an account could only fail.
	if _, err := ldap.ValidateDN(userDN); err != nil {
		return
	}

	vm.Unlock = &templates.UnlockOffer{
		TargetDN:  userDN,
		CSRFToken: a.GetCSRFToken(c),
		Name:      accountName(userDN),
	}
}

// accountName is the first RDN value of dn, or dn itself when it does not
// parse.
func accountName(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 || len(parsed.RDNs[0].Attributes) == 0 {
		return dn
	}

	return parsed.RDNs[0].Attributes[0].Value
}

// registerUnlockRoute wires the unlock behind auth and the guard below. Like
// the section route it sits outside the protected group, because the guard has
// to run before that group's session and CSRF middleware.
func (a *App) registerUnlockRoute(r fiber.Router, auth ...fiber.Handler) {
	handlers := append(toAny(auth), a.requireDirectoryWrites, a.handleUnlock)

	r.Post("/users/unlock", a.unlockGuard, handlers...)
}

// unlockGuard makes every answer to the unlock form's htmx request one that
// htmx can swap, as accountSecurityGuard does for the section: an ended session
// gets HX-Redirect to /login, and a request refused before the handler (an
// expired CSRF token, read-only mode, a bad request) gets the section with the
// reason in it and status 200, where htmx 2 would drop a 4xx body.
func (a *App) unlockGuard(c fiber.Ctx) error {
	// Fiber reuses the request buffers: the target is read before the handlers
	// run, as a copy.
	target := strings.Clone(c.FormValue("target_dn"))

	// A request refused before the handler is logged here, so that every
	// request has its line.
	observe := func(status int) {
		if handled, _ := c.Locals(unlockHandledKey).(bool); !handled {
			logUnlock(GetUserDN(c), target, guardRefusalToken(status, refusalReason(c)), 0)
		}
	}

	return hxGuard(c, observe, func(status int) error {
		vm := a.accountSecurityFor(c, target)
		// A form with the token that was just refused would be refused again.
		vm.Unlock = nil
		vm.Result = &templates.UnlockResult{Title: notUnlockedTitle, Message: guardRefusalText(status, refusalReason(c)), Refused: true}

		return templates.AccountSecurityFragment(vm).Render(c.Context(), c.Response().BodyWriter())
	})
}

// guardRefusalKey is the Locals key under which a guard of the unlock route
// records why it refused: the result token of its own refusal.
const guardRefusalKey = "guardRefusal"

// refusalReason is the reason that a guard recorded, empty when none did.
func refusalReason(c fiber.Ctx) string {
	reason, _ := c.Locals(guardRefusalKey).(string)

	return reason
}

// guardRefusalToken is the log result of a request refused before the handler.
// A 403 carries the reason that its guard recorded.
func guardRefusalToken(status int, reason string) string {
	switch {
	case status == fiber.StatusUnauthorized || (status >= 300 && status < 400):
		return unlockRefusedSession
	case status == fiber.StatusForbidden && reason != "":
		return reason
	case status == fiber.StatusForbidden:
		return unlockRefusedCSRF
	default:
		return unlockFailed
	}
}

// guardRefusalText words a refusal that happened before the unlock handler.
func guardRefusalText(status int, reason string) string {
	switch {
	case status == fiber.StatusForbidden && reason == unlockRefusedReadOnly:
		return "LDAP Manager is in read-only mode, so no account can be unlocked."
	case status == fiber.StatusForbidden:
		return "The security token of this page has expired, so nothing was sent to the directory. Reload the page and try again."
	case status == fiber.StatusBadRequest:
		return "The request did not name one valid account to unlock, so nothing was sent to the directory."
	default:
		return "The request could not be completed. Reload the page to see the current state."
	}
}
