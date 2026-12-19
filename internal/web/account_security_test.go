package web

import (
	"context"
	"errors"
	"iter"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// fakeSecurityClient answers base searches from a map of entries and the
// password expiry from a canned value. Like a directory, it returns only the
// attributes the request names, so a constructed attribute that the code
// forgets to ask for is missing from the answer.
type fakeSecurityClient struct {
	mu         sync.Mutex
	entries    map[string]map[string][]string
	failures   map[string]error
	requests   []*goldap.SearchRequest
	expiry     ldap.PasswordExpiry
	expiryErr  error
	expiryUser *ldap.User
	expiryRuns int
	delay      time.Duration // pause before the answer for the policy entry
	delayDN    string        // an entry whose every read waits for delayDNFor
	delayDNFor time.Duration
	deadlines  []time.Time // the deadline of the context of each request, zero when none
}

func newFakeSecurityClient() *fakeSecurityClient {
	return &fakeSecurityClient{
		entries:  map[string]map[string][]string{},
		failures: map[string]error{},
	}
}

func (f *fakeSecurityClient) put(dn string, attrs map[string][]string) {
	f.entries[strings.ToLower(dn)] = attrs
}

func (f *fakeSecurityClient) SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		f.record(ctx, req)

		key := strings.ToLower(req.BaseDN)
		f.pause(key)

		entry, err := f.answer(req, key)
		yield(entry, err)
	}
}

// record keeps the request and the deadline of its context.
func (f *fakeSecurityClient) record(ctx context.Context, req *goldap.SearchRequest) {
	deadline, _ := ctx.Deadline()

	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, req)
	f.deadlines = append(f.deadlines, deadline)
}

// pause waits where a test asked for a slow answer.
func (f *fakeSecurityClient) pause(key string) {
	if f.delay > 0 && key == strings.ToLower(secPolicyDN) {
		time.Sleep(f.delay)
	}

	if f.delayDN != "" && key == strings.ToLower(f.delayDN) {
		time.Sleep(f.delayDNFor)
	}
}

// answer is the entry of the request with the attributes asked for, or the
// error that a test set or that a missing entry gives.
func (f *fakeSecurityClient) answer(req *goldap.SearchRequest, key string) (*goldap.Entry, error) {
	if err := f.failures[key]; err != nil {
		return nil, err
	}

	stored, ok := f.entries[key]
	if !ok {
		return nil, goldap.NewError(goldap.LDAPResultNoSuchObject, errors.New("no such object"))
	}

	visible := map[string][]string{}

	for _, want := range req.Attributes {
		for name, values := range stored {
			if strings.EqualFold(name, want) {
				visible[name] = values
			}
		}
	}

	return goldap.NewEntry(req.BaseDN, visible), nil
}

func (f *fakeSecurityClient) PasswordExpiryFor(_ context.Context, user *ldap.User) (ldap.PasswordExpiry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.expiryRuns++
	f.expiryUser = user

	return f.expiry, f.expiryErr
}

var securityNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const (
	secUserDN   = "cn=alice,ou=people,dc=test,dc=local"
	secPolicyDN = "cn=default,ou=policies,dc=test,dc=local"
)

// fileTime renders t as an Active Directory FILETIME.
func fileTime(t time.Time) string {
	return strconv.FormatInt((t.Unix()+fileTimeEpochSeconds)*10_000_000, 10)
}

// ldapTime renders t as a GeneralizedTime.
func ldapTime(t time.Time) string { return t.UTC().Format("20060102150405Z") }

func rowOf(t *testing.T, vm *templates.AccountSecurityVM, label string) templates.AccountSecurityRow {
	t.Helper()

	for _, row := range vm.Rows {
		if row.Label == label {
			return row
		}
	}

	require.Failf(t, "row missing", "no row %q", label)

	return templates.AccountSecurityRow{}
}

func adUser(attrs map[string][]string) *fakeSecurityClient {
	f := newFakeSecurityClient()
	f.put(secUserDN, attrs)

	return f
}

func buildAD(t *testing.T, f *fakeSecurityClient) *templates.AccountSecurityVM {
	t.Helper()

	return buildAccountSecurity(t.Context(), f, true, secUserDN, securityNow)
}

func TestAccountSecurityAD_Locked(t *testing.T) {
	lockedAt := securityNow.Add(-10 * time.Minute)

	t.Run("computed lock bit set", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{
			"msDS-User-Account-Control-Computed": {"16"},
			"lockoutTime":                        {fileTime(lockedAt)},
		}))

		row := rowOf(t, vm, labelLocked)
		assert.Equal(t, "Yes", row.Value)
		assert.Equal(t, templates.SecurityAlert, row.Level)
		assert.Contains(t, row.Detail, "Locked since 2026-12-18 11:50 UTC")
		assert.True(t, vm.Locked)
	})

	// The defect of the old badge: lockoutTime keeps a value after the lock
	// period ended, the computed bit is clear.
	t.Run("lockoutTime set but the computed bit is clear", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{
			"msDS-User-Account-Control-Computed": {"0"},
			"lockoutTime":                        {fileTime(lockedAt)},
		}))

		row := rowOf(t, vm, labelLocked)
		assert.Equal(t, "No", row.Value)
		assert.Empty(t, row.Detail)
		assert.False(t, vm.Locked)
	})

	t.Run("other computed flags do not read as a lock", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"msDS-User-Account-Control-Computed": {"8388608"}}))

		assert.Equal(t, "No", rowOf(t, vm, labelLocked).Value)
	})

	// A hidden computed attribute must not fall back to lockoutTime.
	t.Run("hidden computed attribute reads unknown", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"lockoutTime": {fileTime(lockedAt)}}))

		row := rowOf(t, vm, labelLocked)
		assert.Equal(t, "Unknown", row.Value)
		assert.Equal(t, templates.SecurityUnknown, row.Level)
		assert.False(t, vm.Locked)
	})

	t.Run("an unreadable value reads unknown", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"msDS-User-Account-Control-Computed": {"locked"}}))

		assert.Equal(t, "Unknown", rowOf(t, vm, labelLocked).Value)
	})
}

func TestAccountSecurityAD_AsksForTheConstructedAttributes(t *testing.T) {
	f := adUser(map[string][]string{})
	buildAD(t, f)

	require.Len(t, f.requests, 1)
	req := f.requests[0]
	assert.Equal(t, goldap.ScopeBaseObject, req.Scope)
	assert.Equal(t, secUserDN, req.BaseDN)
	assert.Contains(t, req.Attributes, "msDS-User-Account-Control-Computed")
	assert.Contains(t, req.Attributes, "msDS-UserPasswordExpiryTimeComputed")
	assert.Contains(t, req.Attributes, "badPwdCount")
}

func TestAccountSecurityAD_FailedAttempts(t *testing.T) {
	failedAt := securityNow.Add(-2 * time.Minute)

	t.Run("count and latest time", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{
			"badPwdCount": {"3"}, "badPasswordTime": {fileTime(failedAt)},
		}))

		row := rowOf(t, vm, labelFailed)
		assert.Equal(t, "3 recorded", row.Value)
		assert.Equal(t, "Latest at 2026-12-18 11:58 UTC.", row.Detail)
	})

	t.Run("zero reads none recorded, not no failed attempts", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"badPwdCount": {"0"}}))

		row := rowOf(t, vm, labelFailed)
		assert.Equal(t, "None recorded", row.Value)
		assert.Contains(t, row.Detail, "also what Active Directory reports when it has no record")
	})

	t.Run("hidden count reads unknown", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"badPasswordTime": {fileTime(failedAt)}}))

		assert.Equal(t, "Unknown", rowOf(t, vm, labelFailed).Value)
	})
}

func TestAccountSecurityAD_PasswordRows(t *testing.T) {
	changedAt := securityNow.Add(-48 * time.Hour)

	t.Run("changed and not required", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{
			"pwdLastSet": {fileTime(changedAt)}, "msDS-User-Account-Control-Computed": {"0"},
		}))

		assert.Equal(t, "2026-12-16 12:00 UTC", rowOf(t, vm, labelChanged).Value)
		assert.Equal(t, "No", rowOf(t, vm, labelMustChange).Value)
	})

	// [MS-ADTS] 3.1.1.4.5.17: UF_PASSWORD_EXPIRED (0x800000) is set for
	// pwdLastSet 0 only when the account's password can expire.
	t.Run("password expired bit means a change is required", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{
			"pwdLastSet": {"0"}, "msDS-User-Account-Control-Computed": {"8388608"},
		}))

		assert.Equal(t, "Not recorded", rowOf(t, vm, labelChanged).Value)
		must := rowOf(t, vm, labelMustChange)
		assert.Equal(t, "Yes", must.Value)
		assert.Equal(t, templates.SecurityWarn, must.Level)
	})

	t.Run("pwdLastSet zero without the bit forces no change", func(t *testing.T) {
		// DONT_EXPIRE_PASSWORD: the computed bit stays clear.
		vm := buildAD(t, adUser(map[string][]string{
			"pwdLastSet": {"0"}, "msDS-User-Account-Control-Computed": {"0"},
		}))

		assert.Equal(t, "No", rowOf(t, vm, labelMustChange).Value)
	})

	t.Run("hidden computed attribute reads unknown for the change", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"pwdLastSet": {"0"}}))

		assert.Equal(t, "Not recorded", rowOf(t, vm, labelChanged).Value)
		assert.Equal(t, "Unknown", rowOf(t, vm, labelMustChange).Value)
	})

	t.Run("hidden pwdLastSet reads unknown for the time", func(t *testing.T) {
		vm := buildAD(t, adUser(map[string][]string{"msDS-User-Account-Control-Computed": {"0"}}))

		assert.Equal(t, "Unknown", rowOf(t, vm, labelChanged).Value)
		assert.Equal(t, "No", rowOf(t, vm, labelMustChange).Value)
	})
}

func TestAccountSecurityAD_Expiry(t *testing.T) {
	expiresAt := securityNow.Add(30 * 24 * time.Hour)

	t.Run("hands the computed expiry to the library and prints its answer", func(t *testing.T) {
		f := adUser(map[string][]string{
			"pwdLastSet":                          {fileTime(securityNow.Add(-time.Hour))},
			"msDS-UserPasswordExpiryTimeComputed": {fileTime(expiresAt)},
		})
		f.expiry = ldap.PasswordExpiry{Status: ldap.PasswordExpires, At: expiresAt}

		vm := buildAD(t, f)

		require.NotNil(t, f.expiryUser)
		assert.Equal(t, expiresAt.Unix(), f.expiryUser.PasswordExpiresAt)
		assert.False(t, f.expiryUser.MustChangePassword)
		row := rowOf(t, vm, labelExpires)
		assert.Equal(t, "2027-01-17 12:00 UTC", row.Value)
		assert.Empty(t, row.Detail)
	})

	t.Run("an expired password is said so in words", func(t *testing.T) {
		f := adUser(map[string][]string{})
		f.expiry = ldap.PasswordExpiry{Status: ldap.PasswordExpires, At: securityNow.Add(-time.Hour)}

		row := rowOf(t, buildAD(t, f), labelExpires)
		assert.Equal(t, "Expired.", row.Detail)
		assert.Equal(t, templates.SecurityWarn, row.Level)
	})

	t.Run("never expires uses the sentinel -1", func(t *testing.T) {
		f := adUser(map[string][]string{"msDS-UserPasswordExpiryTimeComputed": {"9223372036854775807"}})
		f.expiry = ldap.PasswordExpiry{Status: ldap.PasswordNeverExpires}

		row := rowOf(t, buildAD(t, f), labelExpires)
		assert.Equal(t, int64(-1), f.expiryUser.PasswordExpiresAt)
		assert.Equal(t, "Never", row.Value)
	})

	t.Run("must change reaches the library", func(t *testing.T) {
		f := adUser(map[string][]string{"pwdLastSet": {"0"}, "msDS-User-Account-Control-Computed": {"8388608"}})
		f.expiry = ldap.PasswordExpiry{Status: ldap.PasswordMustChange}

		row := rowOf(t, buildAD(t, f), labelExpires)
		assert.True(t, f.expiryUser.MustChangePassword)
		assert.Equal(t, "Change required at next sign-in", row.Value)
	})

	t.Run("an unknown expiry and a failed lookup both read unknown", func(t *testing.T) {
		f := adUser(map[string][]string{})
		assert.Equal(t, "Unknown", rowOf(t, buildAD(t, f), labelExpires).Value)

		f.expiryErr = errors.New("boom")
		assert.Equal(t, "Unknown", rowOf(t, buildAD(t, f), labelExpires).Value)
	})
}

func TestAccountSecurity_EntryNotReadable(t *testing.T) {
	for name, isAD := range map[string]bool{"Active Directory": true, "OpenLDAP": false} {
		t.Run(name+" hidden entry", func(t *testing.T) {
			vm := buildAccountSecurity(t.Context(), newFakeSecurityClient(), isAD, secUserDN, securityNow)

			assert.False(t, vm.Locked)
			assert.Contains(t, vm.Note, "cannot read this entry")
			require.Len(t, vm.Rows, 5)

			for _, row := range vm.Rows {
				assert.Equal(t, "Unknown", row.Value, row.Label)
			}
		})
	}

	t.Run("directory error", func(t *testing.T) {
		f := newFakeSecurityClient()
		f.failures[strings.ToLower(secUserDN)] = errors.New("connection reset")

		vm := buildAccountSecurity(t.Context(), f, true, secUserDN, securityNow)
		assert.Contains(t, vm.Note, "could not be read just now")
		assert.NotContains(t, vm.Note, "connection reset", "no internals on the page")
	})
}

// policyClient is an OpenLDAP fake: the user entry names the policy.
func policyClient(user, policy map[string][]string) *fakeSecurityClient {
	f := newFakeSecurityClient()
	if user != nil {
		if _, ok := user["pwdPolicySubentry"]; !ok {
			user["pwdPolicySubentry"] = []string{secPolicyDN}
		}

		f.put(secUserDN, user)
	}

	if policy != nil {
		f.put(secPolicyDN, policy)
	}

	return f
}

func buildPpolicy(t *testing.T, f *fakeSecurityClient) *templates.AccountSecurityVM {
	t.Helper()

	return buildAccountSecurity(t.Context(), f, false, secUserDN, securityNow)
}

func lockingPolicy(duration string) map[string][]string {
	return map[string][]string{
		"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"TRUE"}, "pwdLockoutDuration": {duration}, "pwdMaxAge": {"7776000"},
	}
}

func TestAccountSecurityPpolicy_Lock(t *testing.T) {
	cases := []struct {
		name       string
		locked     string
		policy     map[string][]string
		wantValue  string
		wantDetail string
		wantLocked bool
	}{
		{
			name: "locked within the duration", locked: ldapTime(securityNow.Add(-30 * time.Minute)),
			policy: lockingPolicy("3600"), wantValue: "Yes", wantLocked: true,
			wantDetail: "Locked since 2026-12-18 11:30 UTC. It ends by itself at 2026-12-18 12:30 UTC.",
		},
		{
			name: "expired lock", locked: ldapTime(securityNow.Add(-2 * time.Hour)),
			policy: lockingPolicy("3600"), wantValue: "No",
			wantDetail: "The lock from 2026-12-18 10:00 UTC ended at 2026-12-18 11:00 UTC.",
		},
		{
			name: "permanent administrative lock", locked: "000001010000Z",
			policy: lockingPolicy("3600"), wantValue: "Yes", wantLocked: true,
			wantDetail: "Locked until an administrator removes the lock.",
		},
		{
			name: "duration zero locks until an administrator unlocks", locked: ldapTime(securityNow.Add(-24 * time.Hour)),
			policy: lockingPolicy("0"), wantValue: "Yes", wantLocked: true,
			wantDetail: "Locked since 2026-12-17 12:00 UTC, until an administrator removes the lock.",
		},
		{
			name: "lock in the future is not in effect", locked: ldapTime(securityNow.Add(time.Hour)),
			policy: lockingPolicy("3600"), wantValue: "No",
			wantDetail: "A lock starts at 2026-12-18 13:00 UTC.",
		},
		// slapd 2.6.15 account_locked(): a stamp in the future returns "not locked"
		// before pwdLockoutDuration is looked at, so duration 0 changes nothing.
		{
			name: "future stamp with duration zero is not yet a lock", locked: ldapTime(securityNow.Add(time.Hour)),
			policy: lockingPolicy("0"), wantValue: "No",
			wantDetail: "A lock starts at 2026-12-18 13:00 UTC.",
		},
		{
			name: "absent duration means until an administrator unlocks", locked: ldapTime(securityNow.Add(-24 * time.Hour)),
			policy: map[string][]string{"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"TRUE"}}, wantValue: "Yes", wantLocked: true,
			wantDetail: "Locked since 2026-12-17 12:00 UTC, until an administrator removes the lock.",
		},
		{
			name: "a stamp without enforced lockout is no lock", locked: ldapTime(securityNow.Add(-time.Minute)),
			policy:    map[string][]string{"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"FALSE"}, "pwdLockoutDuration": {"3600"}},
			wantValue: "No", wantDetail: "A lock is recorded at 2026-12-18 11:59 UTC, but the password policy does not enforce lockout.",
		},
		{
			name: "a permanent stamp without enforced lockout is no lock", locked: "000001010000Z",
			policy:    map[string][]string{"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"FALSE"}},
			wantValue: "No", wantDetail: "A lock is recorded as permanent (time 0), but the password policy does not enforce lockout.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vm := buildPpolicy(t, policyClient(map[string][]string{"pwdAccountLockedTime": {tc.locked}}, tc.policy))

			row := rowOf(t, vm, labelLocked)
			assert.Equal(t, tc.wantValue, row.Value)
			assert.Equal(t, tc.wantDetail, row.Detail)
			assert.Equal(t, tc.wantLocked, vm.Locked)
		})
	}
}

func TestAccountSecurityPpolicy_LockNeedsTheVisiblePolicy(t *testing.T) {
	user := func() map[string][]string {
		return map[string][]string{"pwdAccountLockedTime": {ldapTime(securityNow.Add(-time.Minute))}}
	}

	t.Run("readable policy is the control", func(t *testing.T) {
		vm := buildPpolicy(t, policyClient(user(), lockingPolicy("3600")))
		assert.Equal(t, "Yes", rowOf(t, vm, labelLocked).Value)
	})

	t.Run("policy entry hidden", func(t *testing.T) {
		vm := buildPpolicy(t, policyClient(user(), nil))

		row := rowOf(t, vm, labelLocked)
		assert.Equal(t, "Unknown", row.Value)
		assert.Contains(t, row.Detail, "A lock is recorded at 2026-12-18 11:59 UTC.")
		assert.Contains(t, row.Detail, "The password policy could not be read with your account.")
		assert.False(t, vm.Locked)
	})

	t.Run("policy entry visible but its attributes hidden", func(t *testing.T) {
		vm := buildPpolicy(t, policyClient(user(), map[string][]string{"cn": {"default"}}))

		row := rowOf(t, vm, labelLocked)
		assert.Equal(t, "Unknown", row.Value, "a policy read as lockout off would claim No")
		assert.Contains(t, row.Detail, "not readable with your account")
	})

	t.Run("entry names no policy", func(t *testing.T) {
		u := user()
		u["pwdPolicySubentry"] = nil // pragma: allowlist secret
		f := newFakeSecurityClient()
		f.put(secUserDN, u)

		row := rowOf(t, buildPpolicy(t, f), labelLocked)
		assert.Equal(t, "Unknown", row.Value)
		assert.Contains(t, row.Detail, "default policy that only the server configuration names")
	})

	t.Run("policy read fails", func(t *testing.T) {
		f := policyClient(user(), lockingPolicy("3600"))
		f.failures[strings.ToLower(secPolicyDN)] = errors.New("timeout")

		assert.Equal(t, "Unknown", rowOf(t, buildPpolicy(t, f), labelLocked).Value)
	})

	t.Run("a time that is no time", func(t *testing.T) {
		vm := buildPpolicy(t, policyClient(map[string][]string{"pwdAccountLockedTime": {"yesterday"}}, lockingPolicy("3600")))

		assert.Equal(t, "Unknown", rowOf(t, vm, labelLocked).Value)
		assert.False(t, vm.Locked)
	})
}

// A policy attribute the bind cannot read looks like an absent one. Absent
// pwdLockout means FALSE for slapd, so reading it as that would print "No" for
// a policy the user cannot see: the lock row reads Unknown instead.
func TestAccountSecurityPpolicy_LockNeedsTheLockoutFlagAndAValidDuration(t *testing.T) {
	stamp := func() map[string][]string {
		return map[string][]string{"pwdAccountLockedTime": {ldapTime(securityNow.Add(-24 * time.Hour))}}
	}

	cases := map[string]map[string][]string{
		"pwdLockout hidden":            {"pwdAttribute": {"2.5.4.35"}, "pwdLockoutDuration": {"3600"}, "pwdMaxAge": {"7776000"}},
		"pwdLockout not a boolean":     {"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"maybe"}, "pwdLockoutDuration": {"3600"}},
		"pwdLockoutDuration malformed": {"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"TRUE"}, "pwdLockoutDuration": {"an hour"}},
		"pwdLockoutDuration negative":  {"pwdAttribute": {"2.5.4.35"}, "pwdLockout": {"TRUE"}, "pwdLockoutDuration": {"-5"}},
	}

	for name, policy := range cases {
		t.Run(name, func(t *testing.T) {
			vm := buildPpolicy(t, policyClient(stamp(), policy))

			row := rowOf(t, vm, labelLocked)
			assert.Equal(t, "Unknown", row.Value)
			assert.Equal(t, templates.SecurityUnknown, row.Level)
			assert.Contains(t, row.Detail, "A lock is recorded at 2026-12-17 12:00 UTC.")
			assert.False(t, vm.Locked)
		})
	}

	t.Run("the other rows keep what the policy does show", func(t *testing.T) {
		user := stamp()
		user["pwdChangedTime"] = []string{ldapTime(securityNow.Add(-time.Hour))}
		f := policyClient(user, cases["pwdLockout hidden"])

		assert.Equal(t, "2027-03-18 11:00 UTC", rowOf(t, buildPpolicy(t, f), labelExpires).Value)
	})
}

func TestAccountSecurityPpolicy_NoLockAttribute(t *testing.T) {
	vm := buildPpolicy(t, policyClient(map[string][]string{"pwdChangedTime": {ldapTime(securityNow)}}, lockingPolicy("3600")))

	row := rowOf(t, vm, labelLocked)
	assert.Equal(t, "No lock recorded", row.Value)
	assert.Contains(t, row.Detail, "absent or not readable")
	assert.False(t, vm.Locked)
}

func TestAccountSecurityPpolicy_FailedAttempts(t *testing.T) {
	vm := buildPpolicy(t, policyClient(map[string][]string{
		"pwdFailureTime": {ldapTime(securityNow.Add(-10 * time.Minute)), ldapTime(securityNow.Add(-5 * time.Minute))},
	}, lockingPolicy("3600")))

	row := rowOf(t, vm, labelFailed)
	assert.Equal(t, "2 recorded", row.Value)
	assert.Equal(t, "Latest at 2026-12-18 11:55 UTC.", row.Detail)

	none := buildPpolicy(t, policyClient(map[string][]string{"pwdChangedTime": {ldapTime(securityNow)}}, lockingPolicy("3600")))
	assert.Equal(t, "None recorded", rowOf(t, none, labelFailed).Value)
}

func TestAccountSecurityPpolicy_PasswordRows(t *testing.T) {
	changed := securityNow.Add(-24 * time.Hour)

	mustChangePolicy := func(value string) map[string][]string {
		p := lockingPolicy("3600")
		if value != "" {
			p["pwdMustChange"] = []string{value}
		}

		return p
	}
	reset := map[string][]string{"pwdChangedTime": {ldapTime(changed)}, "pwdReset": {"TRUE"}}

	vm := buildPpolicy(t, policyClient(reset, mustChangePolicy("TRUE")))

	assert.Equal(t, "2026-12-17 12:00 UTC", rowOf(t, vm, labelChanged).Value)
	assert.Equal(t, "Yes", rowOf(t, vm, labelMustChange).Value)

	// slapd 2.6.15 requires pwdMustChange TRUE in the policy as well as
	// pwdReset TRUE in the entry.
	assert.Equal(t, "No", rowOf(t, buildPpolicy(t, policyClient(reset, mustChangePolicy("FALSE"))), labelMustChange).Value)
	assert.Equal(t, "Unknown", rowOf(t, buildPpolicy(t, policyClient(reset, mustChangePolicy(""))), labelMustChange).Value,
		"an absent pwdMustChange cannot be told from a hidden one")
	assert.Equal(t, "Unknown", rowOf(t, buildPpolicy(t, policyClient(reset, nil)), labelMustChange).Value)

	vm = buildPpolicy(t, policyClient(map[string][]string{"pwdChangedTime": {ldapTime(changed)}, "pwdReset": {"FALSE"}}, lockingPolicy("3600")))
	assert.Equal(t, "No", rowOf(t, vm, labelMustChange).Value)

	vm = buildPpolicy(t, policyClient(map[string][]string{"pwdFailureTime": {ldapTime(changed)}}, lockingPolicy("3600")))
	assert.Equal(t, "Unknown", rowOf(t, vm, labelChanged).Value)
	assert.Equal(t, "No flag recorded", rowOf(t, vm, labelMustChange).Value)
}

func TestAccountSecurityPpolicy_Expiry(t *testing.T) {
	changed := securityNow.Add(-24 * time.Hour)
	user := func() map[string][]string { return map[string][]string{"pwdChangedTime": {ldapTime(changed)}} }

	// The expiry is worked out from the pwdMaxAge this page read, with no
	// further call to the directory.
	t.Run("changed time plus the maximum age of the policy this page read", func(t *testing.T) {
		f := policyClient(user(), lockingPolicy("3600"))

		row := rowOf(t, buildPpolicy(t, f), labelExpires)
		assert.Equal(t, "2027-03-17 12:00 UTC", row.Value)
		assert.Zero(t, f.expiryRuns, "no call to the library's policy read")
	})

	t.Run("never expires only when the policy shows its maximum age as 0", func(t *testing.T) {
		zero := lockingPolicy("3600")
		zero["pwdMaxAge"] = []string{"0"}
		assert.Equal(t, "Never", rowOf(t, buildPpolicy(t, policyClient(user(), zero)), labelExpires).Value)

		hidden := lockingPolicy("3600")
		delete(hidden, "pwdMaxAge")

		row := rowOf(t, buildPpolicy(t, policyClient(user(), hidden)), labelExpires)
		assert.Equal(t, "Unknown", row.Value, "a hidden pwdMaxAge is not 'never expires'")
		assert.Contains(t, row.Detail, "shows no maximum age")

		invalid := lockingPolicy("3600")
		invalid["pwdMaxAge"] = []string{"soon"}

		row = rowOf(t, buildPpolicy(t, policyClient(user(), invalid)), labelExpires)
		assert.Equal(t, "Unknown", row.Value)
		assert.Contains(t, row.Detail, "cannot read")
	})

	t.Run("an empty pwdMaxAge is no number and reads unknown", func(t *testing.T) {
		empty := lockingPolicy("3600")
		empty["pwdMaxAge"] = []string{""}

		row := rowOf(t, buildPpolicy(t, policyClient(user(), empty)), labelExpires)
		assert.Equal(t, "Unknown", row.Value)
		assert.Contains(t, row.Detail, "pwdMaxAge")
	})

	t.Run("an unreadable policy reads unknown", func(t *testing.T) {
		assert.Equal(t, "Unknown", rowOf(t, buildPpolicy(t, policyClient(user(), nil)), labelExpires).Value)
	})
}

// LDAP attribute names are case-insensitive: a directory that returns another
// spelling than the one requested still gives its values.
func TestAccountSecurity_AttributeNamesAreCaseInsensitive(t *testing.T) {
	f := adUser(map[string][]string{"MSDS-USER-ACCOUNT-CONTROL-COMPUTED": {"16"}, "LOCKOUTTIME": {fileTime(securityNow.Add(-time.Minute))}})

	vm := buildAD(t, f)
	assert.Equal(t, "Yes", rowOf(t, vm, labelLocked).Value)
	assert.True(t, vm.Locked)

	policy := lockingPolicy("3600")
	policy["PWDLOCKOUT"] = policy["pwdLockout"]
	delete(policy, "pwdLockout")

	vm = buildPpolicy(t, policyClient(map[string][]string{
		"PWDACCOUNTLOCKEDTIME": {ldapTime(securityNow.Add(-time.Minute))}, "PWDPOLICYSUBENTRY": {secPolicyDN},
	}, policy))
	assert.Equal(t, "Yes", rowOf(t, vm, labelLocked).Value)
}

// The time-dependent rows use the clock after the reads: a lock that ended
// while the policy was read does not show as a lock.
func TestAccountSecurityPpolicy_ClockIsReadAfterTheReads(t *testing.T) {
	stamp := time.Now().Add(-3599 * time.Second) // ends within the next second
	f := policyClient(map[string][]string{"pwdAccountLockedTime": {ldapTime(stamp)}}, lockingPolicy("3600"))
	f.delay = 1500 * time.Millisecond

	vm := buildAccountSecurity(t.Context(), f, false, secUserDN, time.Time{})

	row := rowOf(t, vm, labelLocked)
	assert.Equal(t, "No", row.Value)
	assert.Contains(t, row.Detail, "ended at", "the clock was taken before the policy read")
	assert.False(t, vm.Locked)
}

func TestAccountSecurityPpolicy_DirectoryWithoutTheOverlay(t *testing.T) {
	f := newFakeSecurityClient()
	f.put(secUserDN, map[string][]string{"cn": {"alice"}, "uid": {"alice"}})

	vm := buildPpolicy(t, f)

	assert.False(t, vm.Locked)
	assert.Contains(t, vm.Note, "No password-policy attributes")
	assert.Contains(t, vm.Note, "eDirectory")
	require.Len(t, vm.Rows, 5)

	for _, row := range vm.Rows {
		assert.Equal(t, "Unknown", row.Value, row.Label)
		assert.NotEqual(t, "No lock recorded", row.Value)
	}
}

func TestAccountSecurity_RowsNeverMixUpTheStates(t *testing.T) {
	// A value that says Yes or No always carries a level or text that the
	// section prints, so colour is never the only signal.
	vm := buildAD(t, adUser(map[string][]string{
		"msDS-User-Account-Control-Computed": {"16"}, "badPwdCount": {"5"}, "pwdLastSet": {"0"},
	}))

	for _, row := range vm.Rows {
		assert.NotEmpty(t, row.Value, row.Label)
	}
}

// A DN with an escaped comma before the separator is valid and must be read.
func TestReadOwnEntry_AcceptsAnEscapedCommaBeforeTheSeparator(t *testing.T) {
	dn := "cn=Smith\\,,ou=people,dc=test,dc=local"
	f := newFakeSecurityClient()
	f.put(dn, map[string][]string{"pwdChangedTime": {ldapTime(securityNow)}})

	entry, err := readOwnEntry(t.Context(), f, dn, []string{"pwdChangedTime"})
	require.NoError(t, err)
	assert.NotEmpty(t, entry.GetAttributeValue("pwdChangedTime"))

	for _, bad := range []string{"", "no equals sign", "cn=a\x00b,dc=test", strings.Repeat("a", 5000)} {
		_, err := readOwnEntry(t.Context(), f, bad, nil)
		assert.Error(t, err, "%q", bad)
	}
}

// A number of seconds beyond the range of a duration would wrap to a negative
// one and read a held lock as ended: the three policy values read Unknown there.
func TestAccountSecurityPpolicy_SecondsAtTheBoundary(t *testing.T) {
	const largest = "9223372036" // math.MaxInt64 / 1e9
	for _, attr := range []string{"pwdLockoutDuration", "pwdMaxIdle", "pwdMaxAge"} {
		label := labelLocked
		if attr == "pwdMaxAge" {
			label = labelExpires
		}

		for name, tc := range map[string]struct {
			value   string
			unknown bool
		}{
			"largest duration":   {largest, false},
			"one more":           {"9223372037", true},
			"beyond int64":       {"99999999999999999999", true},
			"huge but parseable": {"9223372036854775807", true},
			"negative":           {"-1", true},
		} {
			t.Run(attr+"/"+name, func(t *testing.T) {
				policy := lockingPolicy("3600")
				policy[attr] = []string{tc.value}

				user := map[string][]string{
					"pwdAccountLockedTime": {ldapTime(securityNow.Add(-time.Hour))},
					"pwdChangedTime":       {ldapTime(securityNow.Add(-time.Hour))},
				}

				row := rowOf(t, buildPpolicy(t, policyClient(user, policy)), label)
				if tc.unknown {
					assert.Equal(t, "Unknown", row.Value)
					assert.Contains(t, row.Detail, attr, "the reason names the value")
				} else {
					assert.NotEqual(t, "Unknown", row.Value)
				}
			})
		}
	}
}
