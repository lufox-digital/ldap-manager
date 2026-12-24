package web

import (
	"errors"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
)

// The users can fail for different reasons, so the message says that it names
// the first one.
func TestRemovalFailureText(t *testing.T) {
	notListed := goldap.NewError(goldap.LDAPResultNoSuchAttribute, errors.New("modify/delete: member: no such value"))

	assert.Equal(t, "Failed to remove any of 2 users from the group. First reason: The member list of the group does not name the member.",
		removalFailureText(0, 2, notListed))
	assert.Equal(t, "Removed 2 / 3 users from the group. First reason: The member list of the group does not name the member.",
		removalFailureText(2, 3, notListed))
}
