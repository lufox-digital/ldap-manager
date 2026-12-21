package web

import (
	"testing"
	"time"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
)

// The checks of slapd 2.6.15 account_locked() beyond the lock stamp: validity
// window first, then pwdLockout, the temporary lock and the idle limit. The
// library reads the lock attributes; a case without a lock state of its own
// has the library find no lock.
func TestAccountSecurityPpolicy_LockChecksOfSlapd(t *testing.T) {
	policy := func(extra map[string]string) map[string][]string {
		p := lockingPolicy("3600")
		for k, v := range extra {
			p[k] = []string{v}
		}

		return p
	}
	notLocking := func() map[string][]string {
		p := policy(map[string]string{"pwdLockout": "FALSE"})

		return p
	}
	ago := func(d time.Duration) string { return ldapTime(securityNow.Add(-d)) }
	ahead := func(d time.Duration) string { return ldapTime(securityNow.Add(d)) }

	cases := []struct {
		name       string
		user       map[string][]string
		policy     map[string][]string
		lock       ldap.AccountLockState
		wantValue  string
		wantDetail string
	}{
		{
			name: "start time in the future", user: map[string][]string{"pwdStartTime": {ahead(time.Hour)}},
			policy: policy(nil), wantValue: "Yes", wantDetail: "not valid before 2026-12-18 13:00 UTC",
		},
		{
			name: "start time in the future locks without pwdLockout", user: map[string][]string{"pwdStartTime": {ahead(time.Hour)}},
			policy: notLocking(), wantValue: "Yes", wantDetail: "not valid before",
		},
		{
			name: "start time that does not parse", user: map[string][]string{"pwdStartTime": {"tomorrow"}},
			policy: policy(nil), wantValue: "Yes", wantDetail: "pwdStartTime cannot be read",
		},
		{
			name: "start time in the past", user: map[string][]string{"pwdStartTime": {ago(time.Hour)}},
			policy: policy(nil), wantValue: "No lock recorded",
		},
		{
			name: "end time passed locks without pwdLockout", user: map[string][]string{"pwdEndTime": {ago(time.Minute)}},
			policy: notLocking(), wantValue: "Yes", wantDetail: "valid until 2026-12-18 11:59 UTC",
		},
		{
			name: "end time passed locks with the policy unreadable", user: map[string][]string{"pwdEndTime": {ago(time.Minute)}},
			policy: nil, wantValue: "Yes", wantDetail: "pwdEndTime",
		},
		{
			name: "end time that does not parse", user: map[string][]string{"pwdEndTime": {"never"}},
			policy: policy(nil), wantValue: "Yes", wantDetail: "pwdEndTime cannot be read",
		},
		{
			name: "end time ahead", user: map[string][]string{"pwdEndTime": {ahead(time.Hour)}},
			policy: policy(nil), wantValue: "No lock recorded",
		},
		{
			name: "temporary lock after failures", user: map[string][]string{"pwdAccountTmpLockoutEnd": {ahead(time.Minute)}},
			lock:   ldap.AccountLockState{Status: ldap.AccountLocked, Kind: ldap.AccountLockTemporary, Until: securityNow.Add(time.Minute)},
			policy: policy(nil), wantValue: "Yes", wantDetail: "Locked after failed sign-ins until 2026-12-18 12:01 UTC",
		},
		{
			name: "temporary lock needs pwdLockout", user: map[string][]string{"pwdAccountTmpLockoutEnd": {ahead(time.Minute)}},
			lock:   ldap.AccountLockState{Status: ldap.AccountNotLocked, LockoutNotEnforced: true},
			policy: notLocking(), wantValue: "No lock recorded",
		},
		{
			name: "temporary lock over", user: map[string][]string{"pwdAccountTmpLockoutEnd": {ago(time.Minute)}},
			policy: policy(nil), wantValue: "No lock recorded",
		},
		{
			name: "idle longer than pwdMaxIdle", user: map[string][]string{"pwdLastSuccess": {ago(48 * time.Hour)}},
			policy: policy(map[string]string{"pwdMaxIdle": "86400"}), wantValue: "Unknown", wantDetail: "records last binds",
		},
		{
			name: "idle within pwdMaxIdle", user: map[string][]string{"pwdLastSuccess": {ago(time.Hour)}},
			policy: policy(map[string]string{"pwdMaxIdle": "86400"}), wantValue: "No lock recorded",
		},
		{
			name: "idle limit needs pwdLockout", user: map[string][]string{"pwdLastSuccess": {ago(48 * time.Hour)}},
			policy: func() map[string][]string {
				p := notLocking()
				p["pwdMaxIdle"] = []string{"86400"}

				return p
			}(),
			wantValue: "No lock recorded",
		},
		{
			// slapd applies the idle limit only where the database records last
			// binds, which a client cannot see; pwdLastSuccess does not show it.
			name: "idle by password change time only", user: map[string][]string{"pwdChangedTime": {ago(48 * time.Hour)}},
			policy: policy(map[string]string{"pwdMaxIdle": "86400"}), wantValue: "Unknown", wantDetail: "records last binds",
		},
		{
			name: "a lock by the stamp stands when the idle limit has passed",
			user: map[string][]string{"pwdLastSuccess": {ago(48 * time.Hour)}, "pwdAccountLockedTime": {ago(time.Minute)}},
			lock: ldap.AccountLockState{
				Status: ldap.AccountLocked, Kind: ldap.AccountLockDuration, LockedAt: securityNow.Add(-time.Minute), Until: securityNow.Add(59 * time.Minute),
			},
			policy: policy(map[string]string{"pwdMaxIdle": "86400"}), wantValue: "Yes", wantDetail: "Locked since",
		},
		{
			name: "pwdMaxIdle that is not a number", user: map[string][]string{"pwdLastSuccess": {ago(time.Hour)}},
			policy: policy(map[string]string{"pwdMaxIdle": "a day"}), wantValue: "Unknown", wantDetail: "pwdMaxIdle",
		},
		{
			name: "no stamp and no readable policy", user: map[string][]string{"pwdChangedTime": {ago(time.Hour)}},
			policy: nil, wantValue: "Unknown", wantDetail: "depends on the password policy",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := map[string][]string{}
			for k, v := range tc.user {
				user[k] = v
			}

			if _, ok := user["pwdChangedTime"]; !ok {
				user["pwdChangedTime"] = []string{ago(time.Minute)}
			}

			lock := tc.lock
			if lock == (ldap.AccountLockState{}) {
				lock = ldap.AccountLockState{Status: ldap.AccountNotLocked}
			}

			f := policyClient(user, tc.policy)
			f.lock(secUserDN, lock)

			row := rowOf(t, buildPpolicy(t, f), labelLocked)

			assert.Equal(t, tc.wantValue, row.Value)
			assert.Contains(t, row.Detail, tc.wantDetail)
		})
	}
}

// Everything the evaluation reads is requested: the fake returns only the
// attributes asked for, so a missing one would read as absent.
func TestAccountSecurityPpolicy_RequestsWhatSlapdChecks(t *testing.T) {
	for _, attr := range []string{"pwdStartTime", "pwdEndTime", "pwdAccountTmpLockoutEnd", "pwdLastSuccess"} {
		assert.Contains(t, ppolicyUserAttrs, attr)
	}

	assert.Contains(t, ppolicyPolicyAttrs, "pwdMaxIdle")
}
