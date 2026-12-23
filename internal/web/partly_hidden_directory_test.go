package web

import (
	"slices"
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/require"
)

// partlyHiddenDirectory holds entries of which the bound account may not read
// or search the attributes in hidden, named "dn attribute" in lower case. As
// slapd does, it leaves such an attribute out of the answer, and the filter
// (!(attribute=*)) matches no entry then. undefined are the ppolicy attributes
// that the schema lacks.
type partlyHiddenDirectory struct {
	entries   map[string][][2]string
	hidden    []string
	undefined []string
}

func (d *partlyHiddenDirectory) isHidden(dn, attr string) bool {
	return slices.Contains(d.hidden, strings.ToLower(dn+" "+attr))
}

func (d *partlyHiddenDirectory) visible(dn string) wireEntry {
	entry := wireEntry{dn: dn}

	for _, a := range d.entries[dn] {
		if !d.isHidden(dn, a[0]) {
			entry.attrs = append(entry.attrs, a)
		}
	}

	return entry
}

// provablyAbsent answers the filter (!(attr=*)) for the entry dn.
func (d *partlyHiddenDirectory) provablyAbsent(dn, attr string) bool {
	if d.isHidden(dn, attr) || slices.Contains(d.undefined, attr) {
		return false
	}

	return !slices.ContainsFunc(d.entries[dn], func(a [2]string) bool { return strings.EqualFold(a[0], attr) })
}

func (d *partlyHiddenDirectory) search(req wireSearch) []wireEntry {
	const schemaDN = "cn=Subschema"

	switch req.base {
	case "":
		return []wireEntry{{attrs: [][2]string{{"subschemaSubentry", schemaDN}}}}
	case schemaDN:
		var types [][2]string

		for _, name := range []string{
			"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd", "pwdPolicySubentry", "pwdMaxIdle", "pwdLastSuccess", "pwdChangedTime",
		} {
			if !slices.Contains(d.undefined, name) {
				types = append(types, [2]string{"attributeTypes", "( 1.2.3 NAME '" + name + "' )"})
			}
		}

		return []wireEntry{{dn: schemaDN, attrs: types}}
	}

	attr := ""
	if _, rest, found := strings.Cut(req.filter, "(!("); found {
		attr, _, _ = strings.Cut(rest, "=*)")
	}

	var found []wireEntry

	for dn := range d.entries {
		inScope := strings.EqualFold(dn, req.base) || (req.base == testBaseDN && strings.Contains(dn, "ou=people"))
		if inScope && (attr == "" || d.provablyAbsent(dn, attr)) {
			found = append(found, d.visible(dn))
		}
	}

	return found
}

const testBaseDN = "dc=test,dc=local"

// client is a real client of the directory.
func (d *partlyHiddenDirectory) client(t *testing.T) *ldap.LDAP {
	t.Helper()

	client, err := ldap.New(ldap.Config{Server: newWireDirectory(t, d.search).url(), BaseDN: testBaseDN},
		"cn=viewer,"+testBaseDN, "pw-viewer")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	return client
}

// policyDirectory is a directory with the user secUserDN under the policy
// secPolicyDN.
func policyDirectory(user, policy [][2]string, hidden ...string) *partlyHiddenDirectory {
	return &partlyHiddenDirectory{
		entries: map[string][][2]string{
			secUserDN: append([][2]string{
				{"objectClass", "inetOrgPerson"}, {"cn", "alice"}, {"uid", "alice"}, {"pwdPolicySubentry", secPolicyDN},
			}, user...),
			secPolicyDN: append([][2]string{
				{"objectClass", "pwdPolicy"}, {"pwdAttribute", "2.5.4.35"}, {"pwdLockout", "TRUE"}, {"pwdLockoutDuration", "3600"},
			}, policy...),
		},
		hidden: hidden,
	}
}
