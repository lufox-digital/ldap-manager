// Package ldap_cache — seed_for_tests.go: exposes test-only seeding hooks
// that bypass LDAP I/O. NOT for production use; named with the
// `ForTesting` suffix per the Go convention so calls stand out at review.
//
//nolint:revive // package name intentionally uses underscore
package ldap_cache

import (
	"time"

	ldap "github.com/netresearch/simple-ldap-go"
)

// AgeRefusedLoginForTesting moves the last refused login, and the last request
// that tried again, d into the past. It does nothing when no login is refused.
// Test code only.
func (m *Manager) AgeRefusedLoginForTesting(d time.Duration) {
	if m.refusedAt.Load() != 0 {
		m.refusedAt.Add(-int64(d))
		m.triedAt.Add(-int64(d))
	}
}

// SetUsersForTesting replaces the user cache with the given slice. Test
// code only — production code should use Refresh().
func (m *Manager) SetUsersForTesting(users []ldap.User) {
	m.Users.setAll(users)
}

// SetGroupsForTesting replaces the group cache. See SetUsersForTesting.
func (m *Manager) SetGroupsForTesting(groups []ldap.Group) {
	m.Groups.setAll(groups)
}

// SetComputersForTesting replaces the computer cache. See SetUsersForTesting.
func (m *Manager) SetComputersForTesting(computers []ldap.Computer) {
	m.Computers.setAll(computers)
}
