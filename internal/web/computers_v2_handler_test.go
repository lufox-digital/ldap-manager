// internal/web/computers_v2_handler_test.go — unit tests for the V2
// computer detail handler.
package web

import (
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
)

// TestBuildComputerDrawerVM_Groups covers both places a membership can be
// recorded: OpenLDAP without the memberof overlay fills only the group's
// member list, Active Directory also the computer's memberOf.
func TestBuildComputerDrawerVM_Groups(t *testing.T) {
	const (
		pcDN       = "cn=pc01,ou=computers,dc=test,dc=local"
		viewer     = "cn=john.doe,ou=users,dc=test,dc=com"
		bigGroupDN = "cn=grp-big,ou=groups,dc=test,dc=local"
	)

	tests := []struct {
		name     string
		memberOf []string
		groups   []ldap.Group
		want     []string
	}{
		{
			name:   "member list only",
			groups: append(fixtureGroups(), fixtureGroup(bigGroupDN, "grp-big", []string{pcDN}, nil)),
			want:   []string{bigGroupDN},
		},
		{
			name:     "memberOf only",
			memberOf: []string{fxLeafDN},
			groups:   fixtureGroups(),
			want:     []string{fxLeafDN},
		},
		{
			name:     "both, listed once",
			memberOf: []string{bigGroupDN},
			groups:   append(fixtureGroups(), fixtureGroup(bigGroupDN, "grp-big", []string{pcDN}, nil)),
			want:     []string{bigGroupDN},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			app, _ := setupFullTestApp(t)
			cachetest.Seed(app.ldapCache, nil, tc.groups,
				[]ldap.Computer{cachetest.NewComputerWithDN(pcDN, "pc01", "pc01$", true, tc.memberOf)})

			vm, ok := app.buildComputerDrawerVM(app.ldapCache, pcDN, viewer)
			require.True(t, ok)

			assert.Equal(t, tc.want, groupDNs(vm.Groups))
		})
	}
}
