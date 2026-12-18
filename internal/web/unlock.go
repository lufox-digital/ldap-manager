package web

import (
	"context"
	"errors"
	"net/url"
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
	unlockTimedOut         = "outcome_unknown_timeout"
	unlockNotLocked        = "refused_not_locked"
	unlockStateUnreadable  = "refused_state_not_readable"
	unlockFailed           = "failed"
	unlockBadRequest       = "rejected_bad_request"
)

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
	actor := GetUserDN(c)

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

	refusal, status := a.unlockAccount(c, actor, target)

	return a.respondToUnlock(c, target, refusal, status)
}

// unlockAccount runs the checks and the write. A nil refusal means the
// directory accepted the unlock. The status is the one a request without
// htmx gets.
func (a *App) unlockAccount(c fiber.Ctx, actor, target string) (*unlockRefusal, int) {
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

	client, closeClient, err := a.unlockClientFor(c)
	if err != nil {
		logUnlock(actor, target, unlockFailed, 0)

		return &unlockRefusal{unlockFailed, "Your sign-in could not be used to reach the directory just now."}, fiber.StatusServiceUnavailable
	}
	defer closeClient()

	ctx, cancel := context.WithTimeout(c.Context(), unlockTimeout)
	defer cancel()

	if refusal := a.privilegedTargetRefusal(ctx, client, actor, target); refusal != nil {
		logUnlock(actor, target, refusal.result, 0)

		return refusal, fiber.StatusForbidden
	}

	if refusal := a.unlockableLockRefusal(c, target); refusal != nil {
		logUnlock(actor, target, refusal.result, 0)

		return refusal, fiber.StatusForbidden
	}

	// The section read has its own time limit: the write gets a fresh one.
	writeCtx, cancelWrite := context.WithTimeout(c.Context(), unlockTimeout)
	defer cancelWrite()

	err = client.UnlockUserContext(writeCtx, target)
	if err == nil {
		logUnlock(actor, target, unlockOK, 0)

		return nil, fiber.StatusOK
	}

	refusal, code := classifyUnlockError(err)
	logUnlock(actor, target, refusal.result, code)

	status := fiber.StatusForbidden
	if refusal.result == unlockFailed || refusal.result == unlockTimedOut {
		status = fiber.StatusBadGateway
	}

	return refusal, status
}

// unlockableLockRefusal sends only a lock the section reads as removable to
// the directory, the same test that offers the button. A request for an
// account that does not read as locked would change nothing, and the log must
// not call it an unlock.
func (a *App) unlockableLockRefusal(c fiber.Ctx, target string) *unlockRefusal {
	vm := a.accountSecurityFor(c, target)

	switch {
	case vm.Locked && vm.LockKind == templates.LockLiftable:
		return nil
	case vm.Locked && vm.LockKind == templates.LockAdministrative:
		return &unlockRefusal{unlockAdminLock, adminLockText}
	case !vm.LockKnown:
		return &unlockRefusal{unlockStateUnreadable, "The lock state of this account could not be read just now, " +
			"so nothing was sent to the directory."}
	default:
		return &unlockRefusal{unlockNotLocked, "Your account does not read this account as locked by a lock that can be removed here, " +
			"so nothing was sent to the directory."}
	}
}

// unlockClientFor opens the client of the signed-in user. Tests inject one.
func (a *App) unlockClientFor(c fiber.Ctx) (unlockClient, func(), error) {
	if a.unlockClient != nil {
		return a.unlockClient, func() {}, nil
	}

	client, err := a.getUserLDAP(c)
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

	member, known := a.groupListsMember(a.unlockGroupDN, actor)
	if !known {
		return false, false
	}

	return member, true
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

	privileged := entry.GetEqualFoldAttributeValue("adminCount") == "1"

	if a.adminGroupDN != "" && !privileged {
		for _, group := range entry.GetEqualFoldAttributeValues("memberOf") {
			privileged = privileged || sameDN(group, a.adminGroupDN)
		}

		if !privileged {
			privileged, err = listedInGroup(ctx, client, a.adminGroupDN, target)
			if err != nil {
				return &unlockRefusal{
					unlockTargetUnreadable,
					"The group membership of this account cannot be checked right now, so the unlock was not attempted.",
				}
			}
		}
	}

	if privileged && !a.resolveAdminCheck()(actor) {
		return &unlockRefusal{unlockRefusedPriv, "This account is privileged. Only administrators may unlock it here."}
	}

	return nil
}

// listedInGroup reports whether the group lists member, asked as a filter on
// the group entry with the caller's own bind. A filter, not the member list:
// Active Directory returns a long list in ranges. A group the bind cannot see
// lists nobody.
func listedInGroup(ctx context.Context, client entrySearcher, groupDN, member string) (bool, error) {
	escaped := goldap.EscapeFilter(member)
	req := goldap.NewSearchRequest(
		groupDN, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		1, int(ownEntryReadTimeout/time.Second), false,
		"(|(member="+escaped+")(uniqueMember="+escaped+"))", []string{"1.1"}, nil,
	)

	found := false

	for _, err := range client.SearchIter(ctx, req) {
		if err != nil {
			if goldap.IsErrorWithCode(err, goldap.LDAPResultNoSuchObject) {
				return false, nil
			}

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

	code := uint16(0)
	if errors.As(err, &ldapErr) {
		code = ldapErr.ResultCode
	}

	switch {
	case errors.Is(err, ldap.ErrAccountAdministrativelyLocked):
		return &unlockRefusal{unlockAdminLock, adminLockText}, code
	case errors.Is(err, ldap.ErrUnlockNotSupported):
		return &unlockRefusal{unlockUnsupported, "This directory does not support unlocking accounts from here."}, code
	case errors.Is(err, ldap.ErrUserNotFound):
		return &unlockRefusal{unlockNotFound, "The account was not found, or your account cannot read it."}, code
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ldap.ErrContextDeadlineExceeded):
		return &unlockRefusal{unlockTimedOut, "The directory did not answer in time. The unlock may still have been applied; " +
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

// respondToUnlock reads the section again with the user's own bind and answers
// with it and the outcome of the request. An htmx request always gets status
// 200, because htmx drops the body of an error status; a plain form post gets
// the status of the outcome and the whole user page.
func (a *App) respondToUnlock(c fiber.Ctx, target string, refusal *unlockRefusal, status int) error {
	htmx := c.Get("HX-Request") == "true"
	userDN := GetUserDN(c)

	vm := a.accountSecurityFor(c, target)
	vm.Result = unlockResultFor(refusal, vm)

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Set(fiber.HeaderCacheControl, "no-store")

	if htmx {
		return templates.AccountSecurityFragment(vm).Render(c.Context(), c.Response().BodyWriter())
	}

	dir := viewerDirectoryFor(c)

	page, ok := a.buildUserDrawerVM(dir, target, userDN)
	if !ok {
		return c.Redirect().Status(fiber.StatusSeeOther).To("/users/" + url.PathEscape(target))
	}

	page.CSRFToken = a.GetCSRFToken(c)
	page.Security = vm

	c.Status(status)

	return templates.UserFullV2(page, a.paletteContextFor(dir, userDN)).
		Render(c.Context(), c.Response().BodyWriter())
}

// unlockResultFor words the outcome for the section. After an accepted unlock
// it says what the read afterwards shows, so the text never claims more than
// the directory answered.
func unlockResultFor(refusal *unlockRefusal, vm *templates.AccountSecurityVM) *templates.UnlockResult {
	switch {
	case refusal != nil && refusal.result == unlockTimedOut:
		return &templates.UnlockResult{Title: "Outcome unknown.", Message: refusal.message, Refused: true}
	case refusal != nil:
		return &templates.UnlockResult{Title: "Not unlocked.", Message: refusal.message, Refused: true}
	case vm.Locked:
		return &templates.UnlockResult{
			Title: "Not unlocked.",
			Message: "The directory accepted the request, but the account still reads as locked in the state read afterwards. " +
				"Another lock may apply, or the server that answered has not seen the change yet.",
			Refused: true,
		}
	case !vm.LockKnown:
		return &templates.UnlockResult{
			Title:   "Unlock sent.",
			Message: "The directory accepted the request, but the state could not be read afterwards.",
		}
	}

	return &templates.UnlockResult{
		Title:   "Unlock sent.",
		Message: "The directory accepted the request. The state read afterwards is shown below.",
	}
}

// offerUnlock adds the unlock form to a section that shows a lock the unlock
// removes. Read-only mode offers none. The group and privilege rules are
// applied when the form is sent, so a refusal can say why.
func (a *App) offerUnlock(c fiber.Ctx, vm *templates.AccountSecurityVM, userDN string) {
	if a.readOnlyMode || vm == nil || !vm.Locked || vm.LockKind != templates.LockLiftable {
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
