package web

import (
	"context"
	"html"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The user page and the password expiry report answer alike, and a policy that
// the signed-in user may not read is no "never expires".
func TestPasswordExpiry_UserPageAndReportAgree(t *testing.T) {
	changed := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)
	user := [][2]string{{"pwdChangedTime", ldapTime(changed)}}
	hidden := func(dn, attr string) string { return dn + " " + attr }

	for name, tc := range map[string]struct {
		directory  *partlyHiddenDirectory
		wantPage   string
		wantDetail string
		wantReport string
		wantCount  int
	}{
		"deadline": {
			directory: policyDirectory(user, [][2]string{{"pwdMaxAge", "86400"}}),
			wantPage:  formatSecurityTime(changed.Add(24 * time.Hour)), wantDetail: "Expired.", wantReport: "expires",
		},
		"maximum age 0": {
			directory: policyDirectory(user, [][2]string{{"pwdMaxAge", "0"}}), wantPage: "Never", wantReport: "never-expires",
		},
		"no maximum age": {
			directory: policyDirectory(user, nil), wantPage: "Never", wantReport: "never-expires",
		},
		"maximum age hidden": {
			directory: policyDirectory(user, [][2]string{{"pwdMaxAge", "86400"}}, hidden(secPolicyDN, "pwdmaxage")),
			wantPage:  "Unknown", wantDetail: "(pwdMaxAge) is not readable", wantReport: "unknown", wantCount: 1,
		},
		"policy reference hidden": {
			directory: policyDirectory(user, [][2]string{{"pwdMaxAge", "86400"}}, hidden(secUserDN, "pwdpolicysubentry")),
			wantPage:  "Unknown", wantDetail: "(pwdPolicySubentry) is not readable", wantReport: "unknown", wantCount: 1,
		},
		"time of the change hidden": {
			directory: policyDirectory(append([][2]string{{"pwdReset", "TRUE"}}, user...), [][2]string{{"pwdMaxAge", "86400"}},
				hidden(secUserDN, "pwdchangedtime")),
			wantPage: "Unknown", wantDetail: "pwdChangedTime is absent or not readable", wantReport: "unknown",
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := tc.directory.client(t)

			row := rowOf(t, buildAccountSecurity(t.Context(), client, false, secUserDN, time.Time{}), labelExpires)
			assert.Equal(t, tc.wantPage, row.Value)
			assert.Contains(t, row.Detail, tc.wantDetail)

			rows, unknown, err := collectExpiryRows(t.Context(), client, 48*time.Hour, true)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.Equal(t, tc.wantReport, rows[0].Status)
			assert.Equal(t, tc.wantCount, unknown.unreadable)
			assert.Equal(t, tc.wantReport == "unknown", unknown.accounts == 1)

			// The accounts that are due: the unknown one is counted, not lost.
			due, unknown, err := collectExpiryRows(t.Context(), client, 48*time.Hour, false)
			require.NoError(t, err)
			assert.Equal(t, tc.wantReport == "expires", len(due) == 1)
			assert.Equal(t, tc.wantCount, unknown.unreadable)
			assert.Equal(t, tc.wantReport == "unknown", unknown.accounts == 1)
		})
	}
}

// "Locked" and "Password expires" depend on one policy and say in the same words
// why it is not known.
func TestAccountSecurityPpolicy_RowsNameOneReason(t *testing.T) {
	reference := secUserDN + " pwdpolicysubentry"
	user := [][2]string{{"pwdChangedTime", ldapTime(time.Now().Add(-time.Hour))}}
	locked := append([][2]string{{"pwdAccountLockedTime", ldapTime(time.Now().Add(-time.Hour))}}, user...)
	policy := [][2]string{{"pwdMaxAge", "86400"}}

	withoutPolicy := policyDirectory(user, nil)
	withoutPolicy.entries[secUserDN] = slices.DeleteFunc(withoutPolicy.entries[secUserDN],
		func(a [2]string) bool { return a[0] == "pwdPolicySubentry" })

	hiddenEntry := policyDirectory(user, policy, secPolicyDN+" pwdattribute", secPolicyDN+" pwdmaxage",
		secPolicyDN+" pwdlockout", secPolicyDN+" pwdlockoutduration")

	for name, tc := range map[string]struct {
		directory *partlyHiddenDirectory
		want      string
	}{
		"reference hidden, no lock recorded": {policyDirectory(user, policy, reference), msgPolicyRefHidden},
		"reference hidden, lock recorded":    {policyDirectory(locked, policy, reference), msgPolicyRefHidden},
		"no reference":                       {withoutPolicy, msgNoPolicy},
		"policy hidden":                      {hiddenEntry, "The attributes of the password policy are not readable with your account."},
	} {
		t.Run(name, func(t *testing.T) {
			vm := buildAccountSecurity(t.Context(), tc.directory.client(t), false, secUserDN, time.Time{})

			row := rowOf(t, vm, labelExpires)
			assert.Equal(t, "Unknown", row.Value)
			assert.Equal(t, tc.want, row.Detail)

			row = rowOf(t, vm, labelLocked)
			assert.Equal(t, "Unknown", row.Value)
			assert.True(t, strings.HasSuffix(row.Detail, msgDependsOnPolicy+tc.want), row.Detail)
		})
	}
}

// The library decides the expiry from the entry this page has read, and the
// row says why it is unknown.
func TestAccountSecurityPpolicy_ExpiryIsTheLibrarysAnswer(t *testing.T) {
	changed := securityNow.Add(-24 * time.Hour)
	client := func(expiry ldap.PasswordExpiry, err error) *fakeSecurityClient {
		f := policyClient(map[string][]string{"pwdChangedTime": {ldapTime(changed)}}, lockingPolicy("3600"))
		f.expiry, f.expiryErr = expiry, err

		return f
	}

	f := client(ldap.PasswordExpiry{Status: ldap.PasswordExpires, At: securityNow.Add(time.Hour)}, nil)
	row := rowOf(t, buildPpolicy(t, f), labelExpires)
	assert.Equal(t, "2026-12-18 13:00 UTC", row.Value)
	assert.Empty(t, row.Detail)

	require.NotNil(t, f.expiryUser)
	assert.Equal(t, secUserDN, f.expiryUser.DN())
	assert.Equal(t, changed.Unix(), f.expiryUser.PwdChangedAt)
	assert.Equal(t, secPolicyDN, f.expiryUser.PasswordPolicyDN)

	row = rowOf(t, buildPpolicy(t, client(ldap.PasswordExpiry{Status: ldap.PasswordNeverExpires}, nil)), labelExpires)
	assert.Equal(t, "Never", row.Value)

	for reason, detail := range map[ldap.PasswordExpiryUnknownReason]string{
		ldap.PasswordExpiryNotReported:               "pwdChangedTime",
		ldap.PasswordExpiryNoPolicy:                  "names no password policy",
		ldap.PasswordExpiryPolicyNotReadable:         "pwdMaxAge",
		ldap.PasswordExpiryPolicySubentryNotReadable: "pwdPolicySubentry",
	} {
		row = rowOf(t, buildPpolicy(t, client(ldap.PasswordExpiry{Reason: reason}, nil)), labelExpires)
		assert.Equal(t, "Unknown", row.Value, reason)
		assert.Contains(t, row.Detail, detail, reason)
	}

	row = rowOf(t, buildPpolicy(t, client(ldap.PasswordExpiry{}, context.DeadlineExceeded)), labelExpires)
	assert.Equal(t, "Unknown", row.Value)
	assert.Equal(t, msgNoAnswer, row.Detail)
}

// The report says how many accounts have no known expiry, instead of leaving
// them out without a word.
func TestHandlePasswordExpiry_CountsUnknownExpiries(t *testing.T) {
	soon := ldap.PasswordExpiry{Status: ldap.PasswordExpires, At: time.Now().Add(48 * time.Hour)}
	hidden := ldap.PasswordExpiry{Reason: ldap.PasswordExpiryPolicyNotReadable}
	silent := ldap.PasswordExpiry{Reason: ldap.PasswordExpiryNotReported}

	app, cookies := adminApp(t)
	page := func(target string, perUser map[string]ldap.PasswordExpiry) string {
		resolver := &fakeExpiryResolver{perUser: perUser}
		for name := range perUser {
			resolver.users = append(resolver.users, userWith(name, true))
		}

		app.expiryResolver = resolver

		resp := getExpiry(t, app, cookies, target)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusOK, resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		return html.UnescapeString(string(body))
	}

	several := map[string]ldap.PasswordExpiry{"alice": soon, "bob": hidden, "carol": hidden, "dave": silent}

	due := page("/password-expiry", several)
	assert.Contains(t, due, "alice")
	assert.Contains(t, due, "3 accounts have no known expiry and are not in this list. \"Show all accounts\" lists them.")
	assert.Contains(t, due, "applies to 2 accounts is not readable with your account")

	all := page("/password-expiry?show=all", several)
	assert.Contains(t, all, "applies to 2 accounts is not readable with your account")
	assert.NotContains(t, all, "not in this list")

	// Only accounts without a known expiry: the empty list claims no more than
	// it knows.
	silentOnly := page("/password-expiry", map[string]ldap.PasswordExpiry{"dave": silent})
	assert.Contains(t, silentOnly, "1 account has no known expiry and is not in this list. \"Show all accounts\" lists it.")
	assert.Contains(t, silentOnly, "No password is known to expire within 30 days.")
	assert.NotContains(t, silentOnly, "is not readable")

	known := page("/password-expiry", map[string]ldap.PasswordExpiry{"alice": soon})
	assert.NotContains(t, known, "no known expiry")
	assert.NotContains(t, known, "is not readable")
}

// One request answers for all users: a loop asks the directory once per user.
func TestCollectExpiryRows_AsksOnceForAllUsers(t *testing.T) {
	resolver := &fakeExpiryResolver{users: []ldap.User{
		userWith("alice", true), userWith("ghost", false), userWith("carol", true),
	}}

	rows, _, err := collectExpiryRows(t.Context(), resolver, time.Hour, true)
	require.NoError(t, err)
	assert.Len(t, rows, 2)
	assert.Equal(t, [][]string{{"alice", "carol"}}, resolver.asked, "one call, without the disabled account")
}
