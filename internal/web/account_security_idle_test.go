package web

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// slapd applies the idle limit (pwdMaxIdle) only when the entry has
// pwdLastSuccess or pwdChangedTime. An attribute that the signed-in user may
// not read is no absent one: the row reads Unknown then, and "No" only when
// the attribute is provably absent.
func TestAccountSecurityPpolicy_IdleLimitHiddenOrAbsent(t *testing.T) {
	const (
		userLast    = secUserDN + " pwdlastsuccess"
		userChanged = secUserDN + " pwdchangedtime"
		policyIdle  = secPolicyDN + " pwdmaxidle"
	)

	ago := func(d time.Duration) string { return ldapTime(time.Now().Add(-d)) }
	last := func(d time.Duration) [2]string { return [2]string{"pwdLastSuccess", ago(d)} }
	changed := func(d time.Duration) [2]string { return [2]string{"pwdChangedTime", ago(d)} }
	day := [][2]string{{"pwdMaxIdle", "86400"}}

	undefined := policyDirectory(nil, nil)
	undefined.undefined = []string{"pwdMaxIdle"}

	notLocking := policyDirectory([][2]string{last(48 * time.Hour)}, day, userLast, policyIdle)
	notLocking.entries[secPolicyDN][2] = [2]string{"pwdLockout", "FALSE"}

	for name, tc := range map[string]struct {
		directory  *partlyHiddenDirectory
		wantValue  string
		wantDetail string
	}{
		"both timestamps hidden": {
			policyDirectory([][2]string{last(48 * time.Hour), changed(72 * time.Hour)}, day, userLast, userChanged),
			"Unknown", "pwdLastSuccess of the entry is not readable",
		},
		"last sign-in hidden, change visible": {
			policyDirectory([][2]string{last(48 * time.Hour), changed(time.Hour)}, day, userLast),
			"Unknown", "pwdLastSuccess of the entry is not readable",
		},
		"no last sign-in, change hidden": {
			policyDirectory([][2]string{changed(48 * time.Hour)}, day, userChanged),
			"Unknown", "pwdChangedTime of the entry is not readable",
		},
		"last sign-in visible, change hidden": {
			policyDirectory([][2]string{last(time.Hour), changed(48 * time.Hour)}, day, userChanged), msgNoLockRecorded, "",
		},
		"both timestamps absent": {policyDirectory(nil, day), msgNoLockRecorded, ""},
		"limit passed": {
			policyDirectory([][2]string{last(48 * time.Hour)}, day), "Unknown", "has passed since",
		},
		"limit hidden": {
			policyDirectory([][2]string{last(48 * time.Hour)}, day, policyIdle),
			"Unknown", "pwdMaxIdle of the password policy is not readable",
		},
		"no limit": {
			policyDirectory([][2]string{last(48 * time.Hour)}, nil, userChanged), msgNoLockRecorded, "",
		},
		"limit 0, timestamps hidden": {
			policyDirectory([][2]string{last(48 * time.Hour)}, [][2]string{{"pwdMaxIdle", "0"}}, userLast, userChanged),
			msgNoLockRecorded, "",
		},
		// slapd 2.4 has no pwdMaxIdle.
		"limit not in the schema":          {undefined, msgNoLockRecorded, ""},
		"policy that does not lock at all": {notLocking, msgNoLockRecorded, msgNotEnforced},
	} {
		t.Run(name, func(t *testing.T) {
			row := rowOf(t, buildAccountSecurity(t.Context(), tc.directory.client(t), false, secUserDN, time.Time{}), labelLocked)
			assert.Equal(t, tc.wantValue, row.Value, row.Detail)

			if tc.wantDetail == "" {
				assert.Empty(t, row.Detail)
			}

			assert.Contains(t, row.Detail, tc.wantDetail)
			assert.NotEqual(t, "Yes", row.Value, "a passed limit is no lock that a client can see")
		})
	}
}
