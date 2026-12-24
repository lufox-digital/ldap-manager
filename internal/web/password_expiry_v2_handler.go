package web

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// defaultExpiryWindowDays is the "expiring soon" horizon when no ?days= is
// given. Thirty days is the common first reminder threshold.
const defaultExpiryWindowDays = 30

// maxExpiryWindowDays caps ?days= so a hostile or fat-fingered value cannot ask
// the directory for an unbounded window. A year is well beyond any reminder
// cadence.
const maxExpiryWindowDays = 366

// handlePasswordExpiryV2 renders the admin-only roster of accounts whose LDAP
// password is expiring. It is gated by RequireAdmin and reads with the
// admin's own credentials: expiry is resolved live from the directory, not the
// cache, because
// the cache cannot compute it (it never holds the domain max-age) and because a
// security roster wants current truth rather than a 30-second-stale snapshot.
//
// Query parameters:
//   - days=N   the "expiring soon" window (default 30, capped at 366)
//   - show=all include every account with its status, not only the ones due
//   - sort/dir column sort, matching the users table
func (a *App) handlePasswordExpiryV2(c fiber.Ctx) error {
	viewerDN, handled, res := a.resolveViewerDN(c)
	if handled {
		return res
	}

	resolver, closeResolver, err := a.effectiveExpiryResolver(c)
	if err != nil {
		return handle500(c, err)
	}
	defer closeResolver()

	days := parseWindowDays(c.Query("days"))
	showAll := c.Query("show") == "all"

	ctx := c.Context()
	window := time.Duration(days) * 24 * time.Hour

	rows, unknown, err := collectExpiryRows(ctx, resolver, window, showAll)
	if err != nil {
		return handle500(c, err)
	}

	sortKey := c.Query("sort", "expires")
	sortDir := normaliseSortDir(c.Query("dir", "asc"))
	sortExpiryRows(rows, sortKey, sortDir)

	flashes := a.takeFlash(c)
	if note := unknown.note(showAll); note != "" {
		flashes = append(flashes, templates.InfoFlash(note))
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	page := templates.PasswordExpiryV2(rows, days, showAll, sortKey, sortDir,
		flashes, a.paletteContextFor(viewerDirectoryFor(c), viewerDN))

	return page.Render(c.Context(), c.Response().BodyWriter())
}

// effectiveExpiryResolver returns the roster's data source and a function that
// releases it: the injected test resolver, else a client bound with the
// signed-in admin's own credentials. The roster never reads with the service
// account, so it lists only accounts the admin's own bind may read.
func (a *App) effectiveExpiryResolver(c fiber.Ctx) (expiryResolver, func(), error) {
	if a.expiryResolver != nil {
		return a.expiryResolver, func() {
			// The injected resolver holds no connection to release.
		}, nil
	}

	client, err := a.getUserLDAP(c)
	if err != nil {
		return nil, nil, err
	}

	return client, func() { _ = client.Close() }, nil
}

// expiryResolver is the slice of the LDAP client the roster needs. Depending
// on an interface rather than *ldap.LDAP lets the row-collection logic — the
// due/show-all split, the disabled-skip, error propagation — be tested with a
// fake instead of a live directory. *ldap.LDAP satisfies it.
type expiryResolver interface {
	FindUsersContext(ctx context.Context) ([]ldap.User, error)
	PasswordExpiriesFor(ctx context.Context, users []ldap.User) ([]ldap.PasswordExpiry, error)
}

// unknownExpiries counts the accounts whose expiry the directory does not tell.
type unknownExpiries struct {
	accounts int
	// unreadable are those of them whose password policy, or which one
	// applies, the bind may not read.
	unreadable int
}

func (u *unknownExpiries) add(reason ldap.PasswordExpiryUnknownReason) {
	u.accounts++

	if reason == ldap.PasswordExpiryPolicyNotReadable || reason == ldap.PasswordExpiryPolicySubentryNotReadable {
		u.unreadable++
	}
}

// note says which accounts the default view leaves out for want of an expiry,
// and in both views how many the admin's own rights are the reason for.
func (u *unknownExpiries) note(showAll bool) string {
	var sentences []string

	switch {
	case showAll || u.accounts == 0:
	case u.accounts == 1:
		sentences = append(sentences,
			"1 account has no known expiry and is not in this list. \"Show all accounts\" lists it.")
	default:
		sentences = append(sentences, strconv.Itoa(u.accounts)+
			" accounts have no known expiry and are not in this list. \"Show all accounts\" lists them.")
	}

	switch u.unreadable {
	case 0:
	case 1:
		sentences = append(sentences, "The password policy that applies to 1 account is not readable with your account, "+
			"so it is unknown when its password expires.")
	default:
		sentences = append(sentences, "The password policy that applies to "+strconv.Itoa(u.unreadable)+
			" accounts is not readable with your account, so it is unknown when their passwords expire.")
	}

	return strings.Join(sentences, " ")
}

// collectExpiryRows resolves the expiry of every enabled account with the
// library and returns the rows to display: all of them, or by default those
// that are due. Due is an account that must change its password, and one whose
// password expires within the window or has expired.
//
// An account without a known expiry is never due, so unknown counts them.
func collectExpiryRows(
	ctx context.Context, resolver expiryResolver, window time.Duration, showAll bool,
) (rows []templates.ExpiryRow, unknown unknownExpiries, err error) {
	users, err := resolver.FindUsersContext(ctx)
	if err != nil {
		return nil, unknown, err
	}

	users = slices.DeleteFunc(users, func(user ldap.User) bool { return !user.Enabled })

	expiries, err := resolver.PasswordExpiriesFor(ctx, users)
	if err != nil {
		return nil, unknown, err
	}

	end := time.Now().Add(window)

	for i := range users {
		if expiries[i].Status == ldap.PasswordExpiryUnknown {
			unknown.add(expiries[i].Reason)
		}

		if showAll || expiries[i].Expired(end) {
			rows = append(rows, newExpiryRow(&users[i], expiries[i]))
		}
	}

	return rows, unknown, nil
}

// newExpiryRow builds a single view-model row from a user and its resolved
// expiry. The status string comes from the library enum so the template and
// the API cannot disagree on the label.
func newExpiryRow(user *ldap.User, expiry ldap.PasswordExpiry) templates.ExpiryRow {
	row := templates.ExpiryRow{
		CN:             user.CN(),
		SAMAccountName: user.SAMAccountName,
		DN:             user.DN(),
		Status:         expiry.Status.String(),
		Expired:        expiry.Expired(time.Now()),
	}
	if expiry.Status == ldap.PasswordExpires {
		row.ExpiresAt = expiry.At.Unix()
		row.HasDeadline = true
	}

	return row
}

// parseWindowDays reads the ?days= window, falling back to the default and
// clamping to a sane range. A non-numeric or non-positive value is treated as
// unset rather than an error — this is a display filter, not an operation.
func parseWindowDays(raw string) int {
	if raw == "" {
		return defaultExpiryWindowDays
	}

	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultExpiryWindowDays
	}
	if n > maxExpiryWindowDays {
		return maxExpiryWindowDays
	}

	return n
}

// sortExpiryRows orders the rows in place by the requested column. The default
// is by deadline ascending, so the most urgent accounts lead.
//
// On the deadline column, rows without a concrete date (must-change, never,
// unknown) always sort to the bottom regardless of direction — reversing the
// direction reverses only the dated rows, keeping the undated ones out of the
// way rather than letting them jump to the top under desc.
func sortExpiryRows(rows []templates.ExpiryRow, key, dir string) {
	if key != "name" && key != "status" {
		sortByDeadline(rows, dir)

		return
	}

	less := expiryLess(key)
	sort.SliceStable(rows, func(i, j int) bool {
		if dir == "desc" {
			return less(rows[j], rows[i])
		}

		return less(rows[i], rows[j])
	})
}

// sortByDeadline sorts dated rows by their deadline in the given direction and
// pins undated rows to the bottom in both directions.
func sortByDeadline(rows []templates.ExpiryRow, dir string) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.HasDeadline != b.HasDeadline {
			// The dated row always precedes the undated one.
			return a.HasDeadline
		}
		if !a.HasDeadline {
			return false // both undated: keep stable order
		}
		if dir == "desc" {
			return a.ExpiresAt > b.ExpiresAt
		}

		return a.ExpiresAt < b.ExpiresAt
	})
}

// expiryLess returns the ascending comparator for the non-deadline columns.
// The deadline column is handled by sortByDeadline, which needs direction- and
// undated-aware ordering the plain comparator cannot express.
func expiryLess(key string) func(a, b templates.ExpiryRow) bool {
	if key == "status" {
		return func(a, b templates.ExpiryRow) bool {
			return a.Status < b.Status
		}
	}

	// "name"
	return func(a, b templates.ExpiryRow) bool {
		return strings.ToLower(a.CN) < strings.ToLower(b.CN)
	}
}
