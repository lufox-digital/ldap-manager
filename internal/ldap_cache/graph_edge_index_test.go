package ldap_cache

import "testing"

// hasEdge keeps an index of data.Edges between calls; it must see edges
// appended after a query and forget edges a replaced, shorter slice dropped.
func TestHasEdge_FollowsAppendedAndReplacedEdges(t *testing.T) {
	first := Edge{Source: mlJdoeDN, Target: mlDevelopersDN, Kind: EdgeMemberOf}
	second := Edge{Source: mlAdminDN, Target: mlAdminsDN, Kind: EdgeMemberOf}
	data := &GraphData{}

	if hasEdge(data, first) {
		t.Fatal("empty graph reports an edge")
	}

	data.Edges = append(data.Edges, first)
	if !hasEdge(data, first) {
		t.Fatal("edge appended after a query is not found")
	}

	data.Edges = append(data.Edges, second)
	if !hasEdge(data, second) {
		t.Fatal("second appended edge is not found")
	}

	data.Edges = []Edge{second}
	if hasEdge(data, first) {
		t.Error("edge dropped by a shorter replacement slice is still reported")
	}

	if !hasEdge(data, second) {
		t.Error("edge kept by the replacement slice is not found")
	}
}
