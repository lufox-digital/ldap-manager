package web

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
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

// adLockedOutFlag is the bit of msDS-User-Account-Control-Computed that
// Active Directory sets while the account is locked out (UF_LOCKOUT, 0x0010).
const adLockedOutFlag = 0x10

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
		"msDS-User-Account-Control-Computed", "lockoutTime", "badPwdCount", "badPasswordTime",
		"pwdLastSet", "msDS-UserPasswordExpiryTimeComputed",
	}
	ppolicyUserAttrs = []string{
		"pwdAccountLockedTime", "pwdFailureTime", "pwdChangedTime", "pwdReset", "pwdPolicySubentry",
		"pwdStartTime", "pwdEndTime", "pwdAccountTmpLockoutEnd", "pwdLastSuccess",
	}
	ppolicyPolicyAttrs = []string{"pwdAttribute", "pwdLockout", "pwdLockoutDuration", "pwdMaxAge", "pwdMaxIdle"}
)

// Row labels of the section.
const (
	labelLocked        = "Locked"
	labelFailed        = "Failed sign-in attempts"
	labelChanged       = "Last password change"
	labelMustChange    = "Password change required"
	labelExpires       = "Password expires"
	securityTimeLayout = "2006-01-02 15:04 UTC"
)

// securityClient is the part of an LDAP client the section needs: reading one
// entry and the password expiry of the library. *ldap.LDAP satisfies it.
type securityClient interface {
	entrySearcher
	PasswordExpiryFor(ctx context.Context, user *ldap.User) (ldap.PasswordExpiry, error)
}

// accountSecurityFor reads the account security of userDN with the signed-in
// user's own bind, never with the service account. It does not fail: when the
// bind or the read fails, every row reads Unknown and says why.
func (a *App) accountSecurityFor(c fiber.Ctx, userDN string) *templates.AccountSecurityVM {
	if !dnUnderBase(userDN, a.ldapConfig.BaseDN) {
		return unknownSecurity("This entry lies outside the directory base this application reads.")
	}

	timeout := a.securityTimeout
	if timeout <= 0 {
		timeout = accountSecurityTimeout
	}

	// One deadline for the dial, the bind and every read.
	ctx, cancel := context.WithTimeout(c.Context(), timeout)
	defer cancel()

	client, release, err := a.effectiveSecurityClient(ctx, c)
	if err != nil {
		log.Warn().Err(err).Msg("account security: no user-bound client")

		if errors.Is(err, context.DeadlineExceeded) {
			return unknownSecurity("The directory did not answer in time.")
		}

		var fiberErr *fiber.Error
		if errors.As(err, &fiberErr) && fiberErr.Code == fiber.StatusUnauthorized {
			return unknownSecurity("The directory rejected your sign-in. Sign in again to see this section.")
		}

		return unknownSecurity("Your sign-in could not be used to read the directory just now.")
	}
	defer release()

	return buildAccountSecurity(ctx, client, a.ldapConfig.IsActiveDirectory, userDN, time.Now())
}

// securityDialer opens a client bound with the signed-in user's credentials.
type securityDialer func(dn, password string) (securityClient, func(), error)

// effectiveSecurityClient returns the reader of the section and a function that
// releases it: the injected test reader, else a client bound with the
// signed-in user's own credentials. The dial and bind have no context of their
// own, so they run in a goroutine and give up with ctx; a client that arrives
// late is closed there. The session is read before, in the request goroutine.
func (a *App) effectiveSecurityClient(ctx context.Context, c fiber.Ctx) (securityClient, func(), error) {
	if a.securityClient != nil {
		return a.securityClient, func() {
			// The injected reader holds no connection to release.
		}, nil
	}

	sess, err := a.sessionStore.Get(c)
	if err != nil {
		return nil, nil, fmt.Errorf("account security: session error: %w", err)
	}

	defer sess.Release()

	dn, _ := sess.Get("dn").(string)
	password, _ := sess.Get("password").(string)

	if dn == "" || password == "" {
		return nil, nil, errors.New("account security: session has no credentials")
	}

	dial := a.securityDial
	if dial == nil {
		dial = func(dn, password string) (securityClient, func(), error) {
			client, err := ldap.New(a.ldapConfig, dn, password, a.ldapOpts...)
			if err != nil {
				return nil, nil, err
			}

			return client, func() { _ = client.Close() }, nil
		}
	}

	type dialed struct {
		client  securityClient
		release func()
		err     error
	}

	done := make(chan dialed, 1)

	go func() {
		client, release, err := dial(dn, password)
		done <- dialed{client, release, err}
	}()

	select {
	case got := <-done:
		if got.err != nil && isRejectedCredentials(got.err) {
			return nil, nil, endSessionOnRejectedCredentials(sess)
		}

		return got.client, got.release, got.err
	case <-ctx.Done():
		go func() {
			if late := <-done; late.release != nil {
				late.release()
			}
		}()

		return nil, nil, ctx.Err()
	}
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

	if isAD {
		return activeDirectorySecurity(ctx, client, entry, now)
	}

	return ppolicySecurity(ctx, client, entry, now)
}

// readFailureReason words a failed read for the user without internals.
func readFailureReason(err error) string {
	switch {
	case errors.Is(err, errEntryNotVisible):
		return "Your account cannot read this entry's security attributes."
	case errors.Is(err, context.DeadlineExceeded):
		return "The directory did not answer in time."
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
	return len(entry.GetAttributeValues(attr)) > 0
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
	ctx context.Context, client securityClient, entry *goldap.Entry, now time.Time,
) *templates.AccountSecurityVM {
	vm := &templates.AccountSecurityVM{}

	locked := adLockedRow(entry)
	vm.Locked = locked.Level == templates.SecurityAlert
	vm.Rows = append(vm.Rows, locked, adFailedRow(entry))

	changed, required := adPasswordRows(entry)
	vm.Rows = append(vm.Rows, changed, required, adExpiryRow(ctx, client, entry, now))

	return vm
}

func adLockedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	const attr = "msDS-User-Account-Control-Computed"

	if !hasValue(entry, attr) {
		return unknownRow(labelLocked, "The lock state is not readable with your account.")
	}

	flags, err := strconv.ParseInt(entry.GetAttributeValue(attr), 10, 64)
	if err != nil {
		return unknownRow(labelLocked, "The directory returned a lock state this page cannot read.")
	}

	if flags&adLockedOutFlag == 0 {
		return templates.AccountSecurityRow{Label: labelLocked, Value: "No"}
	}

	row := templates.AccountSecurityRow{Label: labelLocked, Value: "Yes", Level: templates.SecurityAlert}
	if at, ok := fileTimeToTime(entry.GetAttributeValue("lockoutTime")); ok {
		row.Detail = "Locked since " + formatSecurityTime(at) + "."
	}

	return row
}

func adFailedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	if !hasValue(entry, "badPwdCount") {
		return unknownRow(labelFailed, "The count is not readable with your account.")
	}

	count, err := strconv.Atoi(entry.GetAttributeValue("badPwdCount"))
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
	if at, ok := fileTimeToTime(entry.GetAttributeValue("badPasswordTime")); ok {
		row.Detail = "Latest at " + formatSecurityTime(at) + "."
	}

	return row
}

func adPasswordRows(entry *goldap.Entry) (changed, required templates.AccountSecurityRow) {
	if !hasValue(entry, "pwdLastSet") {
		why := "pwdLastSet is not readable with your account."

		return unknownRow(labelChanged, why), unknownRow(labelMustChange, why)
	}

	raw := entry.GetAttributeValue("pwdLastSet")
	if raw == "0" {
		return templates.AccountSecurityRow{
			Label: labelChanged, Value: "Not recorded",
			Detail: "The password was set so that it must be changed at the next sign-in.",
		}, templates.AccountSecurityRow{
			Label: labelMustChange, Value: "Yes", Level: templates.SecurityWarn,
		}
	}

	required = templates.AccountSecurityRow{Label: labelMustChange, Value: "No"}

	at, ok := fileTimeToTime(raw)
	if !ok {
		return unknownRow(labelChanged, "The directory returned a time this page cannot read."), required
	}

	return templates.AccountSecurityRow{Label: labelChanged, Value: formatSecurityTime(at)}, required
}

// adExpiryRow resolves the expiry with the library's PasswordExpiryFor, which
// reads Active Directory's constructed expiry attribute and must-change flag.
func adExpiryRow(
	ctx context.Context, client securityClient, entry *goldap.Entry, now time.Time,
) templates.AccountSecurityRow {
	user := &ldap.User{
		MustChangePassword: entry.GetAttributeValue("pwdLastSet") == "0",
		PasswordExpiresAt:  adExpiresAt(entry.GetAttributeValue("msDS-UserPasswordExpiryTimeComputed")),
	}

	expiry, err := expiryWithin(ctx, client, user)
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

// expiryWithin runs PasswordExpiryFor so that it ends with ctx. The library's
// read of the password policy is not bound to ctx, so the call runs in its own
// goroutine and a late answer is dropped.
func expiryWithin(ctx context.Context, client securityClient, user *ldap.User) (ldap.PasswordExpiry, error) {
	type answer struct {
		expiry ldap.PasswordExpiry
		err    error
	}

	done := make(chan answer, 1)

	go func() {
		expiry, err := client.PasswordExpiryFor(ctx, user)
		done <- answer{expiry, err}
	}()

	select {
	case got := <-done:
		return got.expiry, got.err
	case <-ctx.Done():
		return ldap.PasswordExpiry{}, ctx.Err()
	}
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
	lockout         bool
	lockoutDuration time.Duration
	maxAgeVisible   bool
	// maxIdle is pwdMaxIdle, 0 when absent.
	maxIdle time.Duration
	// lockoutWhy is set when the lock settings cannot be established, in words
	// for the user. The rest of the policy stays usable.
	lockoutWhy string
}

// readPpolicy reads the policy entry named by the user. why is set when the
// policy is unusable, in words for the user. A policy entry must carry
// pwdAttribute, so a visible entry without it means the bind may not read the
// policy's attributes; reading its lockout flag as false would then claim "not
// enforced" for a policy the user simply cannot see.
func readPpolicy(ctx context.Context, client securityClient, policyDN string) (policy *ppolicyPolicy, why string) {
	if policyDN == "" {
		return nil, "The entry names no password policy. A default policy that only the server configuration names is not visible to this page."
	}

	entry, err := readOwnEntry(ctx, client, policyDN, ppolicyPolicyAttrs)
	if err != nil {
		log.Warn().Err(err).Str("policy_dn", policyDN).Msg("account security: reading the password policy failed")

		return nil, "The password policy could not be read with your account."
	}

	if !hasValue(entry, "pwdAttribute") {
		return nil, "The attributes of the password policy are not readable with your account."
	}

	policy = &ppolicyPolicy{maxAgeVisible: hasValue(entry, "pwdMaxAge")}
	policy.lockout, policy.lockoutDuration, policy.lockoutWhy = lockoutSettings(entry)

	if raw := entry.GetAttributeValue("pwdMaxIdle"); raw != "" {
		seconds, convErr := strconv.ParseInt(raw, 10, 64)
		if convErr != nil || seconds < 0 {
			policy.lockoutWhy = "pwdMaxIdle of the password policy has a value this page cannot read."
		} else {
			policy.maxIdle = time.Duration(seconds) * time.Second
		}
	}

	return policy, ""
}

// lockoutSettings reads pwdLockout and pwdLockoutDuration. An attribute the
// bind may not read looks the same as an absent one, and for slapd an absent
// pwdLockout means FALSE, so a missing pwdLockout cannot be told from a hidden
// one and reads as unknown. An absent pwdLockoutDuration means 0, a lock until
// an administrator removes it (slapo-ppolicy(5)); the same ambiguity remains
// there and is documented. A value that is not a boolean or not a
// non-negative number of seconds is unknown.
func lockoutSettings(entry *goldap.Entry) (lockout bool, duration time.Duration, why string) {
	switch strings.ToUpper(entry.GetAttributeValue("pwdLockout")) {
	case "TRUE":
		lockout = true
	case "FALSE":
		lockout = false
	case "":
		return false, 0, "pwdLockout of the password policy is not readable with your account."
	default:
		return false, 0, "pwdLockout of the password policy has a value this page cannot read."
	}

	raw := entry.GetAttributeValue("pwdLockoutDuration")
	if raw == "" {
		return lockout, 0, ""
	}

	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds < 0 {
		return false, 0, "pwdLockoutDuration of the password policy has a value this page cannot read."
	}

	return lockout, time.Duration(seconds) * time.Second, ""
}

// ppolicySecurity builds the rows from an OpenLDAP entry with the password
// policy overlay.
func ppolicySecurity(
	ctx context.Context, client securityClient, entry *goldap.Entry, now time.Time,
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

	policyDN := entry.GetAttributeValue("pwdPolicySubentry")
	policy, policyWhy := readPpolicy(ctx, client, policyDN)

	locked := ppolicyLockedRow(entry, policy, policyWhy, now)
	vm := &templates.AccountSecurityVM{Rows: []templates.AccountSecurityRow{
		locked, ppolicyFailedRow(entry), ppolicyChangedRow(entry), ppolicyMustChangeRow(entry),
		ppolicyExpiryRow(ctx, client, entry, policy, policyWhy, now),
	}}
	vm.Locked = locked.Level == templates.SecurityAlert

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
	if raw := entry.GetAttributeValue("pwdStartTime"); raw != "" {
		start, ok := slapdTime(raw)

		switch {
		case !ok:
			return lockedYes("pwdStartTime cannot be read as a time; slapd treats the account as locked."), true
		case now.Before(start):
			return lockedYes("The account is not valid before " + formatSecurityTime(start) + " (pwdStartTime)."), true
		}
	}

	if raw := entry.GetAttributeValue("pwdEndTime"); raw != "" {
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

// policyLockRow follows the checks of account_locked() that need pwdLockout:
// the temporary lock after a failure (pwdAccountTmpLockoutEnd) and the idle
// limit (pwdMaxIdle, evaluated by slapd only when the database keeps last
// bind times, which pwdLastSuccess shows).
func policyLockRow(entry *goldap.Entry, policy *ppolicyPolicy, now time.Time) (templates.AccountSecurityRow, bool) {
	if raw := entry.GetAttributeValue("pwdAccountTmpLockoutEnd"); raw != "" {
		end, ok := slapdTime(raw)

		switch {
		case !ok:
			return lockedYes("pwdAccountTmpLockoutEnd cannot be read as a time; slapd treats the account as locked."), true
		case now.Before(end):
			return lockedYes("Locked after failed sign-ins until " + formatSecurityTime(end) + "."), true
		}
	}

	if policy.maxIdle <= 0 {
		return templates.AccountSecurityRow{}, false
	}

	if raw := entry.GetAttributeValue("pwdLastSuccess"); raw != "" {
		if last, ok := slapdTime(raw); ok && now.After(last.Add(policy.maxIdle)) {
			return lockedYes("Not signed in since " + formatSecurityTime(last) +
				", longer than the idle limit of " + policy.maxIdle.String() + " (pwdMaxIdle)."), true
		}

		return templates.AccountSecurityRow{}, false
	}

	// Without pwdLastSuccess slapd falls back to pwdChangedTime, but only when
	// the database keeps last bind times, which this page cannot see.
	if last, ok := slapdTime(entry.GetAttributeValue("pwdChangedTime")); ok && now.After(last.Add(policy.maxIdle)) {
		return unknownRow(labelLocked, "The policy has an idle limit (pwdMaxIdle) of "+policy.maxIdle.String()+
			" and the last password change was at "+formatSecurityTime(last)+
			". Whether the account is locked depends on a database setting this page cannot read."), true
	}

	return templates.AccountSecurityRow{}, false
}

// ppolicyLockedRow evaluates account_locked() of slapd 2.6.15 in its order:
// validity window, pwdLockout, temporary lock, idle limit, lock stamp. A value
// the bind may not read looks absent; where the policy that decides is
// unreadable the row reads Unknown.
func ppolicyLockedRow(
	entry *goldap.Entry, policy *ppolicyPolicy, policyWhy string, now time.Time,
) templates.AccountSecurityRow {
	if row, found := accountValidityRow(entry, now); found {
		return row
	}

	raw := entry.GetAttributeValue("pwdAccountLockedTime")
	recorded := ""

	if raw != "" {
		at, permanent, ok := parsePpolicyTime(raw)
		if !ok {
			return unknownRow(labelLocked, "A lock is recorded, but its time cannot be read.")
		}

		recorded = "recorded as permanent (time 0)"
		if !permanent {
			recorded = "recorded at " + formatSecurityTime(at)
		}
	}

	if policy == nil || policy.lockoutWhy != "" {
		why := policyWhy
		if policy != nil {
			why = policy.lockoutWhy
		}

		known := ""
		if recorded != "" {
			known = "A lock is " + recorded + ". "
		}

		return unknownRow(labelLocked, known+"Whether the account is locked depends on the password policy. "+why)
	}

	if !policy.lockout {
		if raw == "" {
			return lockedNo("No lock recorded", "The password policy does not enforce lockout.")
		}

		return lockedNo("No", "A lock is "+recorded+", but the password policy does not enforce lockout.")
	}

	if row, found := policyLockRow(entry, policy, now); found {
		return row
	}

	if raw == "" {
		return lockedNo("No lock recorded", "pwdAccountLockedTime is absent or not readable with your account.")
	}

	return lockStampRow(raw, policy, now)
}

// lockStampRow evaluates the pwdAccountLockedTime check of account_locked().
func lockStampRow(raw string, policy *ppolicyPolicy, now time.Time) templates.AccountSecurityRow {
	at, permanent, _ := parsePpolicyTime(raw)

	switch {
	case permanent:
		return lockedYes("Locked until an administrator removes the lock.")
	case now.Before(at):
		return lockedNo("No", "A lock starts at "+formatSecurityTime(at)+".")
	case policy.lockoutDuration == 0:
		return lockedYes("Locked since " + formatSecurityTime(at) + ", until an administrator removes the lock.")
	case now.Before(at.Add(policy.lockoutDuration)):
		return lockedYes("Locked since " + formatSecurityTime(at) + ". It ends by itself at " +
			formatSecurityTime(at.Add(policy.lockoutDuration)) + ".")
	default:
		return lockedNo("No", "The lock from "+formatSecurityTime(at)+" ended at "+
			formatSecurityTime(at.Add(policy.lockoutDuration))+".")
	}
}

func ppolicyFailedRow(entry *goldap.Entry) templates.AccountSecurityRow {
	values := entry.GetAttributeValues("pwdFailureTime")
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
	raw := entry.GetAttributeValue("pwdChangedTime")
	if raw == "" {
		return unknownRow(labelChanged, "pwdChangedTime is absent or not readable with your account.")
	}

	at, permanent, ok := parsePpolicyTime(raw)
	if !ok || permanent {
		return unknownRow(labelChanged, "The directory returned a time this page cannot read.")
	}

	return templates.AccountSecurityRow{Label: labelChanged, Value: formatSecurityTime(at)}
}

func ppolicyMustChangeRow(entry *goldap.Entry) templates.AccountSecurityRow {
	switch strings.ToUpper(entry.GetAttributeValue("pwdReset")) {
	case "TRUE":
		return templates.AccountSecurityRow{Label: labelMustChange, Value: "Yes", Level: templates.SecurityWarn}
	case "FALSE":
		return templates.AccountSecurityRow{Label: labelMustChange, Value: "No"}
	default:
		return templates.AccountSecurityRow{
			Label: labelMustChange, Value: "No flag recorded",
			Detail: "pwdReset is absent or not readable with your account.",
		}
	}
}

// ppolicyExpiryRow resolves the expiry with the library's PasswordExpiryFor,
// but only for a password policy this page has read itself. The library reads
// a policy it cannot see as "never expires"; the guards here keep that answer
// from reaching the page when the policy or its pwdMaxAge is hidden.
func ppolicyExpiryRow(
	ctx context.Context, client securityClient, entry *goldap.Entry,
	policy *ppolicyPolicy, policyWhy string, now time.Time,
) templates.AccountSecurityRow {
	if policy == nil {
		return unknownRow(labelExpires, policyWhy)
	}

	changed, permanent, ok := parsePpolicyTime(entry.GetAttributeValue("pwdChangedTime"))
	if !ok || permanent {
		return unknownRow(labelExpires, "The time of the last password change is not readable.")
	}

	user := &ldap.User{PwdChangedAt: changed.Unix(), PasswordPolicyDN: entry.GetAttributeValue("pwdPolicySubentry")}

	expiry, err := expiryWithin(ctx, client, user)
	if err != nil {
		return unknownRow(labelExpires, "The expiry could not be worked out.")
	}

	if expiry.Status == ldap.PasswordNeverExpires && !policy.maxAgeVisible {
		return unknownRow(labelExpires, "The password policy shows no maximum age to your account.")
	}

	return expiryRow(expiry, now, "No expiry is readable with your account.")
}
