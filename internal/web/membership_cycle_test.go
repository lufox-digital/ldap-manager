package web

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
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

var errReferral = goldap.NewError(goldap.LDAPResultReferral, errors.New("held elsewhere"))

// fakeMembershipClient answers base reads and membership filters from groups
// and records the writes.
type fakeMembershipClient struct {
	groups map[string]fakeGroup
	// exactCase makes the base read compare DNs exactly.
	exactCase bool
	fail      func(*goldap.SearchRequest) error
	searches  int
	written   []string
}

func (f *fakeMembershipClient) AddUserToGroup(dn, groupDN string) error {
	f.written = append(f.written, dn+" -> "+groupDN)

	return nil
}

func (f *fakeMembershipClient) SearchPagedIter(
	ctx context.Context, req *goldap.SearchRequest, _ uint32,
) iter.Seq2[*goldap.Entry, error] {
	return f.SearchIter(ctx, req)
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
			if f.matches(dn, g, req) && !yield(goldap.NewEntry(dn, map[string][]string{"memberOf": g.memberOf}), nil) {
				return
			}
		}
	}
}

// matches reports whether req finds the group g named dn: by its name in a base
// read, else by a value of its member lists in the filter.
func (f *fakeMembershipClient) matches(dn string, g fakeGroup, req *goldap.SearchRequest) bool {
	if req.Scope == goldap.ScopeBaseObject {
		// A server ignores case and repeated spaces when it looks up a DN.
		asked := strings.ReplaceAll(req.BaseDN, "  ", " ")

		return dn == asked || !f.exactCase && strings.EqualFold(dn, asked)
	}

	listed := func(attr string, values []string) bool {
		return slices.ContainsFunc(values, func(value string) bool {
			return strings.Contains(req.Filter, "("+attr+"="+goldap.EscapeFilter(value)+")")
		})
	}

	return listed("member", g.member) || listed("uniqueMember", g.uniqueMember)
}

func cycleWriter(client membershipClient) *membershipWriter {
	return (&App{ldapConfig: ldap.Config{BaseDN: cycleBaseDN}}).newMembershipWriter(client)
}

func TestMembershipWriter_Add(t *testing.T) {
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
		{"named by memberOf, not readable", map[string]fakeGroup{b: {memberOf: []string{a}}}, a, b, true},
		{"named by memberOf, not readable, type as OID", map[string]fakeGroup{b: {memberOf: []string{a}}}, "2.5.4.3=a,ou=groups," + cycleBaseDN, b, true},
		{"named by memberOf in another spelling, its own parent by member list", map[string]fakeGroup{
			b: {memberOf: []string{"cn=a  a,ou=groups," + cycleBaseDN}}, cycleDN("a a"): {memberOf: []string{c}},
		}, c, b, true},
		{"named by memberOf with other non-ASCII case", map[string]fakeGroup{
			b: {memberOf: []string{cycleDN("GRÜN")}}, cycleDN("Grün"): {memberOf: []string{c}},
		}, c, b, true},
		{"named by memberOf, not readable, extra spaces", map[string]fakeGroup{b: {memberOf: []string{cycleDN("a a")}}}, "cn=\\20a  A,ou=groups," + cycleBaseDN, b, true},
		{"not readable user with the name of a group", map[string]fakeGroup{b: {memberOf: []string{cycleDN("backup")}}}, "uid=backup,ou=groups," + cycleBaseDN, b, false},
		// a -> b -> c with b hidden from this bind: the path is not detected,
		// because telling the user would disclose b's memberships.
		{"path through a hidden group", map[string]fakeGroup{a: {}, c: {}}, a, c, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &fakeMembershipClient{groups: tt.groups}
			err := cycleWriter(client).add(t.Context(), tt.member, tt.group)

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
func TestMembershipWriter_FailedReadRefuses(t *testing.T) {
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
			err := cycleWriter(client).add(t.Context(), cycleDN("c"), cycleDN("b"))

			require.ErrorIs(t, err, errMembershipUnchecked)
			assert.Empty(t, client.written)
			assert.Contains(t, humaniseLDAPError(err), "could not be read")
			assert.NotContains(t, humaniseLDAPError(err), "connection reset")
		})
	}
}

// An entry that another server holds is no reason to refuse: the directory
// decides about the write, and groups there are not followed further.
func TestMembershipWriter_ReferralIsNotVisible(t *testing.T) {
	t.Parallel()

	foreignUser, foreignGroup := "cn=u,dc=other,dc=local", "cn=g,dc=other,dc=local"
	client := &fakeMembershipClient{
		groups: map[string]fakeGroup{cycleDN("a"): {memberOf: []string{foreignGroup}}},
		fail: func(r *goldap.SearchRequest) error {
			if r.BaseDN == foreignUser || r.BaseDN == foreignGroup {
				return errReferral
			}

			return nil
		},
	}

	require.NoError(t, cycleWriter(client).add(t.Context(), foreignUser, cycleDN("a")))
	require.ErrorIs(t, cycleWriter(client).add(t.Context(), foreignGroup, cycleDN("a")), errMembershipCycle)
}

// One request reads each group once: a bulk add costs one entry read per
// further member or target, not the hierarchy again.
func TestMembershipWriter_ReadsEachGroupOncePerRequest(t *testing.T) {
	t.Parallel()

	a, b, c := cycleDN("a"), cycleDN("b"), cycleDN("c")
	client := &fakeMembershipClient{groups: map[string]fakeGroup{a: {member: []string{b, c}}, b: {}, c: {}}}
	w := cycleWriter(client)

	require.NoError(t, w.add(t.Context(), "cn=one,ou=users,"+cycleBaseDN, b))

	// The member, the group, the parents of b and of a.
	assert.Equal(t, 4, client.searches)

	require.NoError(t, w.add(t.Context(), "cn=two,ou=users,"+cycleBaseDN, b))
	assert.Equal(t, 5, client.searches, "same group: the new member")

	require.NoError(t, w.add(t.Context(), "cn=two,ou=users,"+cycleBaseDN, c))
	assert.Equal(t, 7, client.searches, "sibling: the group and its own parents")

	require.ErrorIs(t, w.add(t.Context(), a, b), errMembershipCycle)
	assert.Len(t, client.written, 3)
}

// Active Directory has no index for uniqueMember, so a filter that names it
// scans the base.
func TestMembershipWriter_ActiveDirectoryFilter(t *testing.T) {
	t.Parallel()

	for _, isAD := range []bool{false, true} {
		var filters []string

		client := &fakeMembershipClient{groups: map[string]fakeGroup{cycleDN("a"): {}}, fail: func(r *goldap.SearchRequest) error {
			if r.Scope == goldap.ScopeWholeSubtree {
				filters = append(filters, r.Filter)
			}

			return nil
		}}
		w := cycleWriter(client)
		w.isAD = isAD

		require.NoError(t, w.add(t.Context(), cycleDN("b"), cycleDN("a")))
		require.Len(t, filters, 1)
		assert.Equal(t, !isAD, strings.Contains(filters[0], "uniqueMember"))
	}
}

// A name that the directory does not know must not answer for a group whose
// name only looks the same, and two groups with such names are two groups.
func TestMembershipWriter_LookalikeNames(t *testing.T) {
	t.Parallel()

	top, mid, decoy := cycleDN("top"), cycleDN("zz mid"), cycleDN("zz\u1680mid")

	t.Run("decoy target before the real one", func(t *testing.T) {
		t.Parallel()

		w := cycleWriter(&fakeMembershipClient{groups: map[string]fakeGroup{top: {member: []string{mid}}, mid: {}}})
		require.NoError(t, w.add(t.Context(), top, decoy))
		require.ErrorIs(t, w.add(t.Context(), top, mid), errMembershipCycle)
	})

	t.Run("decoy member before the real one", func(t *testing.T) {
		t.Parallel()

		w := cycleWriter(&fakeMembershipClient{groups: map[string]fakeGroup{top: {member: []string{mid}}, mid: {}}})
		require.NoError(t, w.add(t.Context(), decoy, mid))
		require.ErrorIs(t, w.add(t.Context(), top, mid), errMembershipCycle)
	})

	t.Run("two groups that differ in a letter the key folds", func(t *testing.T) {
		t.Parallel()

		small, capital := cycleDN("straße"), cycleDN("STRAẞE")
		client := &fakeMembershipClient{exactCase: true, groups: map[string]fakeGroup{small: {}, capital: {}, top: {member: []string{capital}}}}
		w := cycleWriter(client)
		require.NoError(t, w.add(t.Context(), capital, small))
		require.NoError(t, w.add(t.Context(), top, small))
		require.ErrorIs(t, w.add(t.Context(), top, capital), errMembershipCycle)
	})
}

// A name that is no DN, such as Active Directory's <GUID=...>, cannot be
// compared and is refused.
func TestMembershipWriter_RefusesWhatIsNoDN(t *testing.T) {
	t.Parallel()

	client := &fakeMembershipClient{groups: map[string]fakeGroup{cycleDN("a"): {}}}
	err := cycleWriter(client).add(t.Context(), "<GUID=0123456789abcdef0123456789abcdef>", cycleDN("a"))

	require.ErrorIs(t, err, errMembershipUnchecked)
	assert.Empty(t, client.written)
}

func TestDNKey(t *testing.T) {
	t.Parallel()

	const dn = "cn=Dev Team,ou=groups,dc=test,dc=local"

	for _, same := range []string{
		"CN=dev team, OU=Groups,DC=test,DC=local", "cn=Dev  Team,ou=groups,dc=test,dc=local",
		"2.5.4.3=Dev Team,ou=groups,dc=test,dc=local", "commonName=\\20Dev Team,2.5.4.11=groups,domainComponent=test,dc=local",
		"cn=D\\65v Team,ou=groups,dc=test,dc=local",
	} {
		assert.Equal(t, dnKey(dn), dnKey(same), same)
	}

	for _, other := range []string{
		"cn=DevTeam,ou=groups,dc=test,dc=local", "ou=Dev Team,ou=groups,dc=test,dc=local",
		"cn=Dev Team,ou=groups,dc=test", "cn=Dev Team+ou=groups,dc=test,dc=local", "cn=Dev Team\\,ou\\=groups,dc=test,dc=local",
	} {
		assert.NotEqual(t, dnKey(dn), dnKey(other), other)
	}

	assert.Equal(t, dnKey("cn=a+uid=b,dc=x"), dnKey("uid=B+cn=A,dc=x"))
}

func TestMembershipRefusalText(t *testing.T) {
	t.Parallel()

	both := errors.Join(errMembershipCycle, errMembershipUnchecked)

	assert.Equal(t, "Not every entry was added. "+membershipCycleText, membershipRefusalText(1, errMembershipCycle))
	assert.Equal(t, "Nothing was added. "+membershipCycleText+" "+membershipUncheckedText, membershipRefusalText(0, both))
}
