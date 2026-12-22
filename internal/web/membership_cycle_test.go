package web

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const cycleBaseDN = "dc=test,dc=local"

func cycleDN(cn string) string { return "cn=" + cn + ",ou=groups," + cycleBaseDN }

// fakeGroup is what one bind reads of a group: a value it may not read is
// simply not here.
type fakeGroup struct {
	member, uniqueMember, memberOf []string
}

// fakeMembershipClient answers base reads and membership filters from groups
// and records the writes.
type fakeMembershipClient struct {
	groups   map[string]fakeGroup
	fail     func(*goldap.SearchRequest) error
	searches int
	written  []string
}

func (f *fakeMembershipClient) AddUserToGroup(dn, groupDN string) error {
	f.written = append(f.written, dn+" -> "+groupDN)

	return nil
}

func (f *fakeMembershipClient) SearchIter(_ context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	f.searches++

	return func(yield func(*goldap.Entry, error) bool) {
		if f.fail != nil {
			if err := f.fail(req); err != nil {
				yield(nil, err)

				return
			}
		}

		for dn, g := range f.groups {
			found := req.Scope == goldap.ScopeBaseObject && strings.EqualFold(dn, req.BaseDN)
			for attr, values := range map[string][]string{"member": g.member, "uniqueMember": g.uniqueMember} {
				for _, value := range values {
					found = found || strings.Contains(req.Filter, "("+attr+"="+goldap.EscapeFilter(value)+")")
				}
			}

			if found && !yield(goldap.NewEntry(dn, map[string][]string{"memberOf": g.memberOf}), nil) {
				return
			}
		}
	}
}

func cycleApp() *App { return &App{ldapConfig: ldap.Config{BaseDN: cycleBaseDN}} }

func TestAddGroupMember(t *testing.T) {
	t.Parallel()

	a, b, c, d := cycleDN("a"), cycleDN("b"), cycleDN("c"), cycleDN("d")

	// chain is g0 -> g1 -> ... -> g40.
	chain := map[string]fakeGroup{}
	for i := range 40 {
		chain[cycleDN(fmt.Sprintf("g%d", i))] = fakeGroup{member: []string{cycleDN(fmt.Sprintf("g%d", i+1))}}
	}
	chain[cycleDN("g40")] = fakeGroup{}

	tests := []struct {
		name          string
		groups        map[string]fakeGroup
		member, group string
		cycle         bool
	}{
		{"itself, not readable", nil, a, a, true},
		{"itself, other case and spacing", map[string]fakeGroup{a: {}}, "CN=A, OU=Groups,DC=test,DC=local", a, true},
		{"parent by member list", map[string]fakeGroup{a: {member: []string{b}}, b: {}}, a, b, true},
		{"parent by uniqueMember", map[string]fakeGroup{a: {uniqueMember: []string{b}}, b: {}}, a, b, true},
		{"parent by memberOf only", map[string]fakeGroup{a: {}, b: {memberOf: []string{a}}}, a, b, true},
		{"every step by memberOf only", map[string]fakeGroup{a: {}, b: {memberOf: []string{a}}, c: {memberOf: []string{b}}, d: {memberOf: []string{c}}}, a, d, true},
		{"memberOf, then member list", map[string]fakeGroup{a: {member: []string{b}}, b: {}, c: {memberOf: []string{b}}}, a, c, true},
		{"40 levels", chain, cycleDN("g0"), cycleDN("g40"), true},
		{"the other direction", map[string]fakeGroup{a: {member: []string{b}}, b: {member: []string{c}}, c: {}}, c, a, false},
		{"unrelated", map[string]fakeGroup{a: {member: []string{b}}, b: {}, c: {}}, c, b, false},
		{"unrelated, above an existing cycle", map[string]fakeGroup{a: {member: []string{b}}, b: {member: []string{a}}, c: {}}, c, b, false},
		// a -> b -> c with b hidden from this bind: the path is not detected,
		// because telling the user would disclose b's memberships.
		{"path through a hidden group", map[string]fakeGroup{a: {}, c: {}}, a, c, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &fakeMembershipClient{groups: tt.groups}
			err := cycleApp().addGroupMember(t.Context(), client, tt.member, tt.group)

			if tt.cycle {
				require.ErrorIs(t, err, errMembershipCycle)
				assert.Empty(t, client.written)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []string{tt.member + " -> " + tt.group}, client.written)
		})
	}
}

// A check that cannot be completed refuses the write.
func TestAddGroupMember_FailedReadRefuses(t *testing.T) {
	t.Parallel()

	reset := errors.New("connection reset")
	fails := map[string]func(*goldap.SearchRequest) error{
		"read of the group": func(r *goldap.SearchRequest) error {
			if r.BaseDN == cycleDN("b") {
				return reset
			}

			return nil
		},
		"search for the parents": func(r *goldap.SearchRequest) error {
			if r.Scope == goldap.ScopeWholeSubtree {
				return goldap.NewError(goldap.LDAPResultSizeLimitExceeded, reset)
			}

			return nil
		},
		"read of the member": func(r *goldap.SearchRequest) error {
			if r.BaseDN == cycleDN("c") {
				return reset
			}

			return nil
		},
	}

	for name, fail := range fails {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &fakeMembershipClient{groups: map[string]fakeGroup{cycleDN("b"): {}, cycleDN("c"): {}}, fail: fail}
			err := cycleApp().addGroupMember(t.Context(), client, cycleDN("c"), cycleDN("b"))

			require.ErrorIs(t, err, errMembershipUnchecked)
			assert.Empty(t, client.written)
			assert.Contains(t, humaniseLDAPError(err), "could not be read")
			assert.NotContains(t, humaniseLDAPError(err), "connection reset")
		})
	}
}

// A bulk add reads the hierarchy of its one group once, then one entry per
// added member.
func TestGroupLineage_IsReadOncePerBulkAdd(t *testing.T) {
	t.Parallel()

	client := &fakeMembershipClient{groups: map[string]fakeGroup{cycleDN("a"): {member: []string{cycleDN("b")}}, cycleDN("b"): {}}}
	lineage, err := cycleApp().readGroupLineage(t.Context(), client, cycleDN("b"))
	require.NoError(t, err)

	before := client.searches
	require.NoError(t, lineage.add(t.Context(), client, "cn=one,ou=users,"+cycleBaseDN))
	require.NoError(t, lineage.add(t.Context(), client, "cn=two,ou=users,"+cycleBaseDN))
	require.ErrorIs(t, lineage.add(t.Context(), client, cycleDN("a")), errMembershipCycle)

	assert.Equal(t, before+3, client.searches)
	assert.Len(t, client.written, 2)
}
