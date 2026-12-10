package templates

import (
	"strings"
	"testing"

	ldap "github.com/netresearch/simple-ldap-go"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

// TestFormatRecordTimestamp pins m6: a missing creation or modification
// time reads "Unknown", never "Never" or "(not set)".
func TestFormatRecordTimestamp(t *testing.T) {
	for _, v := range []int64{0, -1} {
		if got := formatRecordTimestamp(v); got != "Unknown" {
			t.Errorf("formatRecordTimestamp(%d) = %q, want Unknown", v, got)
		}
	}
	if got := formatRecordTimestamp(1); got == "Unknown" {
		t.Error("a set timestamp must be formatted")
	}

	user := &ldap_cache.FullLDAPUser{User: ldap.User{SAMAccountName: "bob"}}
	html := renderA11y(t, UserFullV2(UserDrawerVM{User: user}, nil))
	if !strings.Contains(html, "<dt>Created</dt><dd>Unknown</dd>") {
		t.Error("user detail must show Created: Unknown when the directory returns no whenCreated")
	}
}

// TestEmptyListStates pins n3: an empty list says whether the directory
// is empty or the filter excludes everything.
func TestEmptyListStates(t *testing.T) {
	cases := []struct {
		name string
		html string
		want string
	}{
		{"computers, no filter", renderA11y(t, ComputersListV2(nil, "", nil, nil, nil, "list", "")), "No computers in this directory."},
		{"computers, OU filter", renderA11y(t, ComputersListV2(nil, "ou=x,dc=example,dc=com", nil, nil, nil, "list", "")), "No computers match this filter."},
		{"groups, no filter", renderA11y(t, GroupsListV2(nil, "", "", "", nil, nil, nil, "list", "")), "No groups in this directory."},
		{"groups, member filter", renderA11y(t, GroupsListV2(nil, "", "uid=a,dc=example,dc=com", "a", nil, nil, nil, "list", "")), "No groups match this filter."},
		{"users, enabled only", renderA11y(t, UsersListV2(nil, false, "", "", "", "", nil, nil, nil, nil, "list", "")), "No enabled users in this directory."},
		{"users, all", renderA11y(t, UsersListV2(nil, true, "", "", "", "", nil, nil, nil, nil, "list", "")), "No users in this directory."},
		{"users, last-logon filter", renderA11y(t, UsersListV2(nil, false, "", "7d", "", "", nil, nil, nil, nil, "list", "")), "No users match this filter."},
	}
	for _, tc := range cases {
		if !strings.Contains(tc.html, tc.want) {
			t.Errorf("%s: missing %q", tc.name, tc.want)
		}
	}
}

// TestTableHeaderSaysUsername pins m7: the sAMAccountName / uid column is
// labelled in plain words that read right on AD and OpenLDAP alike:
// "Username" for people, "Account name" for machine accounts (PC01$).
func TestTableHeaderSaysUsername(t *testing.T) {
	users := renderA11y(t, UsersListTableV2(nil, "table", "", "", "", nil, nil))
	if strings.Contains(users, "SAM account") || !strings.Contains(users, "Username") {
		t.Error("users table header must say Username, not SAM account")
	}

	computers := renderA11y(t, ComputersListTableV2(nil, "table", "", "", "", nil, nil))
	if strings.Contains(computers, "SAM account") || !strings.Contains(computers, "Account name") {
		t.Error("computers table header must say Account name, not SAM account")
	}
}

// TestGraphDenseThreshold pins m8: above the threshold the canvas hides
// labels until hover or focus and the page says so.
func TestGraphDenseThreshold(t *testing.T) {
	mk := func(n int) *ldap_cache.GraphData {
		d := &ldap_cache.GraphData{}
		for i := 0; i < n; i++ {
			d.Nodes = append(d.Nodes, ldap_cache.Node{Label: "n"})
		}

		return d
	}

	if graphIsDense(mk(graphDenseNodes)) {
		t.Errorf("%d nodes must not count as dense", graphDenseNodes)
	}
	if !graphIsDense(mk(graphDenseNodes + 1)) {
		t.Errorf("%d nodes must count as dense", graphDenseNodes+1)
	}
	if graphIsDense(nil) {
		t.Error("nil graph data is not dense")
	}

	html := renderA11y(t, GraphPageV2(GraphPageVM{Data: mk(graphDenseNodes + 1), FocusLabel: "Users"}))
	if !strings.Contains(html, "graph-canvas--dense") || !strings.Contains(html, "names appear when you point at or focus a node") {
		t.Error("dense graph page lacks the dense class or the hint")
	}

	// A list-mode graph has nodes but no edges, so its Relationships table
	// is empty and the hint must point to the list view instead.
	listMode := mk(graphDenseNodes + 1)
	if h := graphDenseHint(GraphPageVM{Data: listMode}); !strings.Contains(h, "list view") || strings.Contains(h, "Relationships table") {
		t.Errorf("hint for a graph without edges = %q, want a pointer to the list view", h)
	}
	withEdges := mk(graphDenseNodes + 1)
	withEdges.Edges = append(withEdges.Edges, ldap_cache.Edge{})
	if h := graphDenseHint(GraphPageVM{Data: withEdges}); !strings.Contains(h, "Relationships table") {
		t.Errorf("hint for a graph with edges = %q, want a pointer to the Relationships table", h)
	}
}
