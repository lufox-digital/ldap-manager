package ldap_cache

import (
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
)

func TestPopulateUsersForGroupFromDataParentGroups(t *testing.T) {
	const (
		childDN  = "cn=child,ou=groups,dc=test,dc=local"
		viaMOf   = "cn=via-memberof,ou=groups,dc=test,dc=local"
		viaList  = "cn=via-member-list,ou=groups,dc=test,dc=local"
		bothDN   = "cn=both,ou=groups,dc=test,dc=local"
		otherDN  = "cn=other,ou=groups,dc=test,dc=local"
		memberDN = "cn=alice,ou=users,dc=test,dc=local"
	)

	group := func(dn string, members, memberOf []string) ldap.Group {
		return ldap.Group{Object: ldap.NewObject(dn, dn), Members: members, MemberOf: memberOf}
	}

	tests := []struct {
		name  string
		child ldap.Group
		all   []ldap.Group
		want  []string
	}{
		{
			// OpenLDAP without the memberof overlay: the parent's member
			// list is the only record of the nesting.
			name:  "parent known only from its member list",
			child: group(childDN, nil, nil),
			all:   []ldap.Group{group(viaList, []string{childDN, memberDN}, nil), group(otherDN, []string{memberDN}, nil)},
			want:  []string{viaList},
		},
		{
			name:  "parent known only from memberOf",
			child: group(childDN, nil, []string{viaMOf}),
			all:   []ldap.Group{group(viaMOf, nil, nil)},
			want:  []string{viaMOf},
		},
		{
			name:  "parent named by both sides is listed once",
			child: group(childDN, nil, []string{bothDN, viaMOf}),
			all:   []ldap.Group{group(bothDN, []string{childDN}, nil), group(viaMOf, nil, nil), group(viaList, []string{childDN}, nil)},
			want:  []string{bothDN, viaMOf, viaList},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			full := PopulateUsersForGroupFromData(&tt.child, nil, append(tt.all, tt.child), true)

			got := make([]string, 0, len(full.ParentGroups))
			for _, p := range full.ParentGroups {
				got = append(got, p.DN())
			}

			if len(got) != len(tt.want) {
				t.Fatalf("parents = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("parents = %v, want %v", got, tt.want)
				}
			}
		})
	}
}
