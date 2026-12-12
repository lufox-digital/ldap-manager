// Package ldap_cache — graph builder: walks the cached user/group/computer
// tables plus OU DNs to produce a concentric relationship graph rooted at
// a focal entity. Pure in-memory; no LDAP round-trips.
//
//nolint:revive // package name intentionally uses underscore
package ldap_cache

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
)

// NodeType enumerates the four entity kinds the graph can display.
type NodeType string

const (
	NodeUser     NodeType = "user"
	NodeGroup    NodeType = "group"
	NodeComputer NodeType = "computer"
	NodeOU       NodeType = "ou"
)

// EdgeKind enumerates the relationship kinds v1 ships. Extensible:
// future values (manager, managedBy) can land without changing the
// JSON shape.
type EdgeKind string

const (
	EdgeMemberOf EdgeKind = "memberOf" // user/computer/group → group
	EdgeContains EdgeKind = "contains" // ou → user/computer
)

// Node is a single entry in the graph. Angle is in radians, [0, 2π).
// Ring 0 is the focus (entity-centred mode); rings 1+ are BFS distances.
// List-page Graph mode uses ring 1 for groups and ring 2 for users — see
// the spec §4.4.
type Node struct {
	DN          string   `json:"dn"`
	Type        NodeType `json:"type"`
	Label       string   `json:"label"`
	Ring        int      `json:"ring"`
	Angle       float64  `json:"angle"`
	Degree      int      `json:"degree"`                // edges incident to this node within the rendered set
	Enabled     *bool    `json:"enabled,omitempty"`     // user / computer only
	MemberCount *int     `json:"memberCount,omitempty"` // group only
	Expandable  bool     `json:"expandable"`
}

// Edge is a directed relationship between two Node.DNs.
type Edge struct {
	Source string   `json:"source"`
	Target string   `json:"target"`
	Kind   EdgeKind `json:"kind"`
}

// Overflow reports whether the BFS walk hit the caps. If truncated, the
// Nodes / Edges slices are a subset and the UI renders a "showing N of
// M" indicator.
type Overflow struct {
	Truncated bool `json:"truncated"`
	Rendered  int  `json:"rendered"`
	Available int  `json:"available"`
}

// GraphData is the full JSON payload the handler returns. Focus is "" in
// list-page Graph mode (no single focal entity) — see spec §4.4.
type GraphData struct {
	Focus    string   `json:"focus"`
	Depth    int      `json:"depth"`
	Nodes    []Node   `json:"nodes"`
	Edges    []Edge   `json:"edges"`
	Overflow Overflow `json:"overflow"`

	// edgeIndex holds the first edgeIndexed entries of Edges for hasEdge.
	edgeIndex   map[Edge]struct{}
	edgeIndexed int
}

// ErrGraphNotFound is returned when BuildGraph is asked for a DN not
// present in any cache. The handler translates this to HTTP 404.
var ErrGraphNotFound = errors.New("graph: focus DN not found in cache")

// Caps from spec §4.3. Used by applyCaps (Task 6).
const (
	graphMaxNodesPerRing = 60
	graphMaxNodesTotal   = 200
)

// BuildGraph walks the cache starting at focus and returns the concentric
// graph truncated by the depth and cap constants. Depth is clamped to
// [1, 3] (out-of-range values silently round to nearest, as per the spec
// endpoint contract).
//
// Focus resolution order: user → group → computer → OU. The first match
// wins; if the DN matches none, returns ErrGraphNotFound.
//
// Layout ((ring, angle) per node) is applied before returning — callers
// get a ready-to-render GraphData.
func (m *Manager) BuildGraph(focusDN string, depth int) (*GraphData, error) {
	if depth < 1 {
		depth = 1
	} else if depth > 3 {
		depth = 3
	}

	// Resolve focus type.
	parents := memberGroupIndex(m.Groups.Get())

	if u, ok := m.Users.FindByDN(focusDN); ok {
		data := m.buildGraphFromUser(*u, depth, parents)
		assignDegrees(data)
		assignConcentric(data)

		return data, nil
	}
	if g, ok := m.Groups.FindByDN(focusDN); ok {
		data := m.buildGraphFromGroup(*g, depth, parents)
		assignDegrees(data)
		assignConcentric(data)

		return data, nil
	}
	if c, ok := m.Computers.FindByDN(focusDN); ok {
		data := m.buildGraphFromComputer(*c, depth, parents)
		assignDegrees(data)
		assignConcentric(data)

		return data, nil
	}
	// OU focus: any DN whose immediate RDN is ou=.
	if parsed, err := goldap.ParseDN(focusDN); err == nil &&
		len(parsed.RDNs) > 0 &&
		strings.EqualFold(parsed.RDNs[0].Attributes[0].Type, "ou") {
		data := m.buildGraphFromOU(focusDN, depth, parents)
		assignDegrees(data)
		assignConcentric(data)

		return data, nil
	}

	return nil, fmt.Errorf("%w: %q", ErrGraphNotFound, focusDN)
}

// BuildListGraph builds a graph for list-page mode: the filtered set
// plus each member's direct groups. Focus is "" (no single focal entity)
// and no node has ring 0. Users/computers live in ring 2; groups in
// ring 1. Used by /users?view=graph, /groups?view=graph, /computers?view=graph.
func (m *Manager) BuildListGraph(filtered []ldap.User, filteredComputers []ldap.Computer) *GraphData {
	data := &GraphData{Focus: "", Depth: 1}
	seen := map[string]int{}
	parents := memberGroupIndex(m.Groups.Get())

	for _, u := range filtered {
		if _, dup := seen[u.DN()]; !dup {
			data.Nodes = append(data.Nodes, userNode(u, 2, false))
			seen[u.DN()] = 2
		}

		m.addListGroupMemberships(data, seen, u.DN(), memberGroupDNs(u.DN(), u.Groups, parents))
	}

	for _, c := range filteredComputers {
		if _, dup := seen[c.DN()]; !dup {
			data.Nodes = append(data.Nodes, computerNode(c, 2))
			seen[c.DN()] = 2
		}

		m.addListGroupMemberships(data, seen, c.DN(), memberGroupDNs(c.DN(), c.Groups, parents))
	}

	applyCaps(data)
	assignDegrees(data)
	assignConcentric(data)

	return data
}

// addListGroupMemberships adds ring-1 group nodes for each groupDN in
// memberGroups (resolving via the cache; missing groups are skipped) and
// a deduped memberOf edge from sourceDN. Used by BuildListGraph for both
// users and computers — same shape, different source type.
func (m *Manager) addListGroupMemberships(data *GraphData, seen map[string]int, sourceDN string, memberGroups []string) {
	for _, gDN := range memberGroups {
		g, ok := m.Groups.FindByDN(gDN)
		if !ok {
			continue
		}

		if _, dup := seen[gDN]; !dup {
			data.Nodes = append(data.Nodes, groupNode(*g, 1, false))
			seen[gDN] = 1
		}

		edge := Edge{Source: sourceDN, Target: gDN, Kind: EdgeMemberOf}
		if !hasEdge(data, edge) {
			data.Edges = append(data.Edges, edge)
		}
	}
}

func (m *Manager) buildGraphFromGroup(g ldap.Group, depth int, parents map[string][]string) *GraphData {
	data := &GraphData{Focus: g.DN(), Depth: depth}
	data.Nodes = append(data.Nodes, groupNode(g, 0, false))
	seen := map[string]int{g.DN(): 0}

	// Ring 1: members (users, computers, or nested groups) + parent groups
	// (any cached group whose Members contains g.DN()).
	for _, memberDN := range g.Members {
		addRingMember(data, seen, m, memberDN, 1, Edge{Source: memberDN, Target: g.DN(), Kind: EdgeMemberOf})
	}

	m.addParentGroups(data, seen, g.DN())

	if depth >= 2 {
		for _, n := range nodesInRing(data, 1) {
			m.expandNode(data, seen, n, 2, parents)
		}
	}

	if depth >= 3 {
		for _, n := range nodesInRing(data, 2) {
			m.expandNode(data, seen, n, 3, parents)
		}
	}

	applyCaps(data)

	return data
}

// addParentGroups adds every cached group whose Members contains childDN
// as a ring-1 node, plus a memberOf edge from childDN to it. The edge is
// appended without a duplicate check: each parent is visited once.
func (m *Manager) addParentGroups(data *GraphData, seen map[string]int, childDN string) {
	for _, parent := range m.Groups.Get() {
		if !slices.Contains(parent.Members, childDN) {
			continue
		}

		if _, dup := seen[parent.DN()]; !dup {
			data.Nodes = append(data.Nodes, groupNode(parent, 1, true))
			seen[parent.DN()] = 1
		}

		data.Edges = append(data.Edges, Edge{Source: childDN, Target: parent.DN(), Kind: EdgeMemberOf})
	}
}

func (m *Manager) buildGraphFromComputer(c ldap.Computer, depth int, parents map[string][]string) *GraphData {
	data := &GraphData{Focus: c.DN(), Depth: depth}
	data.Nodes = append(data.Nodes, computerNode(c, 0))
	seen := map[string]int{c.DN(): 0}

	for _, gDN := range memberGroupDNs(c.DN(), c.Groups, parents) {
		if _, dup := seen[gDN]; dup {
			continue
		}
		if g, ok := m.Groups.FindByDN(gDN); ok {
			data.Nodes = append(data.Nodes, groupNode(*g, 1, true))
			seen[gDN] = 1
			data.Edges = append(data.Edges, Edge{Source: c.DN(), Target: gDN, Kind: EdgeMemberOf})
		}
	}

	if ouDN := immediateOUFromDN(c.DN()); ouDN != "" {
		addOU(data, seen, ouDN, 1, Edge{Source: ouDN, Target: c.DN(), Kind: EdgeContains})
	}

	if depth >= 2 {
		for _, n := range nodesInRing(data, 1) {
			m.expandNode(data, seen, n, 2, parents)
		}
	}

	if depth >= 3 {
		for _, n := range nodesInRing(data, 2) {
			m.expandNode(data, seen, n, 3, parents)
		}
	}

	applyCaps(data)

	return data
}

func (m *Manager) buildGraphFromOU(dn string, depth int, parents map[string][]string) *GraphData {
	data := &GraphData{Focus: dn, Depth: depth}
	data.Nodes = append(data.Nodes, Node{DN: dn, Type: NodeOU, Label: labelForOU(dn), Ring: 0, Expandable: false})
	seen := map[string]int{dn: 0}

	m.addOUChildren(data, seen, dn, 1)

	if depth >= 2 {
		for _, n := range nodesInRing(data, 1) {
			m.expandNode(data, seen, n, 2, parents)
		}
	}

	if depth >= 3 {
		for _, n := range nodesInRing(data, 2) {
			m.expandNode(data, seen, n, 3, parents)
		}
	}

	applyCaps(data)

	return data
}

// assignDegrees counts edges incident to each node (within the
// rendered set) and writes the count to Node.Degree. Used by the
// client-side renderer to scale disc radius proportionally — high-
// degree nodes (e.g. groups with many members) read as visually
// "weightier" than leaves.
func assignDegrees(d *GraphData) {
	deg := make(map[string]int, len(d.Nodes))
	for _, e := range d.Edges {
		deg[e.Source]++
		deg[e.Target]++
	}

	for i := range d.Nodes {
		d.Nodes[i].Degree = deg[d.Nodes[i].DN]
	}
}

// assignConcentric writes (ring, angle) onto each Node.
//
// Ring 0 sits at the origin (single focal node). Ring 1 is sorted by
// (Type, Label, DN) since every node connects to ring 0 and there is
// no parent structure to anchor against.
//
// Rings 2+ use parent-anchored placement: each node's "parent" is the
// ring-(N-1) node it shares an edge with. Children of the same parent
// occupy a contiguous arc whose centre matches the parent's angle and
// whose width is proportional to the parent's child count. Result:
// the layout reads as spokes radiating outward, so visually-clustered
// nodes really do share a connection — answering the "the graph feels
// random" complaint without needing animation.
func assignConcentric(d *GraphData) {
	buckets := map[int][]*Node{}
	for i := range d.Nodes {
		n := &d.Nodes[i]
		buckets[n.Ring] = append(buckets[n.Ring], n)
	}

	// Ring 0: focus.
	for _, n := range buckets[0] {
		n.Angle = 0
	}

	// Ring 1: alphabetical, evenly spaced.
	if r1 := buckets[1]; len(r1) > 0 {
		sort.Slice(r1, func(i, j int) bool {
			if r1[i].Type != r1[j].Type {
				return r1[i].Type < r1[j].Type
			}
			if r1[i].Label != r1[j].Label {
				return r1[i].Label < r1[j].Label
			}

			return r1[i].DN < r1[j].DN
		})

		for i, n := range r1 {
			n.Angle = float64(i) * 2 * math.Pi / float64(len(r1))
		}
	}

	// Build a DN → ring lookup so the parent search can stop at
	// the correct ring without rescanning the full node slice.
	ringOf := make(map[string]int, len(d.Nodes))
	for _, n := range d.Nodes {
		ringOf[n.DN] = n.Ring
	}

	for ring := 2; ring <= 3; ring++ {
		nodes := buckets[ring]
		if len(nodes) == 0 {
			continue
		}

		assignParentAnchoredAngles(d, nodes, ring, ringOf)
	}
}

// assignParentAnchoredAngles places each ring-N node near the angle of
// its ring-(N-1) parent. Children of the same parent share an arc; the
// arc's width scales with the child count so a parent with many
// children doesn't crowd a parent with few.
func assignParentAnchoredAngles(d *GraphData, nodes []*Node, ring int, ringOf map[string]int) {
	groups, parentOrder := groupByParent(d.Edges, nodes, ring, ringOf)

	// Sort parents by their own angle so children inherit the same
	// circular order. Orphans (parentDN=="") sort last.
	parentAngle := map[string]float64{}

	for _, n := range d.Nodes {
		parentAngle[n.DN] = n.Angle
	}

	sortParentsByAngle(parentOrder, parentAngle)

	// Allocate each parent an arc proportional to its child count, then
	// distribute children evenly inside that arc, centred on the
	// parent's angle.
	totalChildren := len(nodes)
	arcPerChild := 2 * math.Pi / float64(totalChildren)

	for _, parent := range parentOrder {
		group := groups[parent]
		// Sort within group for stability.
		sort.Slice(group, func(i, j int) bool {
			return nodeLess(group[i], group[j])
		})

		arcWidth := arcPerChild * float64(len(group))
		centre := parentAngle[parent]

		// Spread children symmetrically around the parent angle.
		for i, n := range group {
			offset := (float64(i) + 0.5) * arcPerChild
			n.Angle = centre - arcWidth/2 + offset
		}
	}
}

// groupByParent groups ring-N nodes by their ring-(N-1) parent DN and
// returns the parents in first-seen order. Orphaned nodes (no parent in
// the previous ring — shouldn't happen but defensive) share the "" key.
func groupByParent(edges []Edge, nodes []*Node, ring int, ringOf map[string]int) (map[string][]*Node, []string) {
	groups := map[string][]*Node{}
	parentOrder := []string{}

	for _, n := range nodes {
		parentDN := ringParentDN(edges, n.DN, ring, ringOf)
		if _, ok := groups[parentDN]; !ok {
			parentOrder = append(parentOrder, parentDN)
		}

		groups[parentDN] = append(groups[parentDN], n)
	}

	return groups, parentOrder
}

// ringParentDN returns the ring-(ring-1) node that shares an edge with
// dn. A node may have multiple parents (e.g. a user that's a member of
// two visible groups); the parent with the smallest DN wins for
// stability across renders. Returns "" when there is none.
func ringParentDN(edges []Edge, dn string, ring int, ringOf map[string]int) string {
	var bestParent string

	for _, e := range edges {
		var candidate string

		switch {
		case e.Source == dn && ringOf[e.Target] == ring-1:
			candidate = e.Target
		case e.Target == dn && ringOf[e.Source] == ring-1:
			candidate = e.Source
		}

		if candidate != "" && (bestParent == "" || candidate < bestParent) {
			bestParent = candidate
		}
	}

	return bestParent
}

// sortParentsByAngle orders parent DNs by their angle; the orphan key ""
// sorts last. The sort is stable so equal angles keep first-seen order.
func sortParentsByAngle(parentOrder []string, parentAngle map[string]float64) {
	sort.SliceStable(parentOrder, func(i, j int) bool {
		ai, oi := parentAngle[parentOrder[i]], parentOrder[i] == ""
		aj, oj := parentAngle[parentOrder[j]], parentOrder[j] == ""

		if oi != oj {
			return !oi
		}

		return ai < aj
	})
}

// nodeLess orders nodes by (Type, Label, DN).
func nodeLess(a, b *Node) bool {
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	if a.Label != b.Label {
		return a.Label < b.Label
	}

	return a.DN < b.DN
}

func (m *Manager) buildGraphFromUser(user ldap.User, depth int, parents map[string][]string) *GraphData {
	data := &GraphData{Focus: user.DN(), Depth: depth}
	data.Nodes = append(data.Nodes, userNode(user, 0, true))

	seen := map[string]int{user.DN(): 0}

	// Ring 1: direct groups + immediate OU.
	for _, groupDN := range memberGroupDNs(user.DN(), user.Groups, parents) {
		if _, dup := seen[groupDN]; dup {
			continue
		}
		if g, ok := m.Groups.FindByDN(groupDN); ok {
			data.Nodes = append(data.Nodes, groupNode(*g, 1, true))
			seen[groupDN] = 1
			data.Edges = append(data.Edges, Edge{Source: user.DN(), Target: groupDN, Kind: EdgeMemberOf})
		}
	}

	if ouDN := immediateOUFromDN(user.DN()); ouDN != "" {
		data.Nodes = append(data.Nodes, Node{DN: ouDN, Type: NodeOU, Label: labelForOU(ouDN), Ring: 1, Expandable: true})
		seen[ouDN] = 1
		data.Edges = append(data.Edges, Edge{Source: ouDN, Target: user.DN(), Kind: EdgeContains})
	}

	if depth < 2 {
		applyCaps(data)

		return data
	}

	// Ring 2: per-ring-1 expansion.
	for _, n1 := range nodesInRing(data, 1) {
		m.expandNode(data, seen, n1, 2, parents)
	}

	if depth < 3 {
		applyCaps(data)

		return data
	}

	// Ring 3: one more hop.
	for _, n2 := range nodesInRing(data, 2) {
		m.expandNode(data, seen, n2, 3, parents)
	}

	applyCaps(data)

	return data
}

// expandNode adds the 1-hop neighbourhood of n to data at ring `targetRing`.
// Skips nodes already in `seen`. Source/target on edges reflects the
// underlying relationship direction (memberOf or contains), not the walk
// direction.
func (m *Manager) expandNode(data *GraphData, seen map[string]int, n Node, targetRing int, parents map[string][]string) {
	switch n.Type {
	case NodeUser:
		m.expandUser(data, seen, n.DN, targetRing, parents)
	case NodeGroup:
		m.expandGroup(data, seen, n.DN, targetRing)
	case NodeComputer:
		m.expandComputer(data, seen, n.DN, targetRing, parents)
	case NodeOU:
		m.addOUChildren(data, seen, n.DN, targetRing)
	}
}

// expandUser adds the cached user's groups and immediate OU at targetRing.
func (m *Manager) expandUser(data *GraphData, seen map[string]int, dn string, targetRing int, parents map[string][]string) {
	u, ok := m.Users.FindByDN(dn)
	if !ok {
		return
	}

	for _, gDN := range memberGroupDNs(u.DN(), u.Groups, parents) {
		addRingMember(data, seen, m, gDN, targetRing, Edge{Source: u.DN(), Target: gDN, Kind: EdgeMemberOf})
	}

	if ouDN := immediateOUFromDN(u.DN()); ouDN != "" {
		addOU(data, seen, ouDN, targetRing, Edge{Source: ouDN, Target: u.DN(), Kind: EdgeContains})
	}
}

// expandGroup adds the cached group's members at targetRing.
func (m *Manager) expandGroup(data *GraphData, seen map[string]int, dn string, targetRing int) {
	g, ok := m.Groups.FindByDN(dn)
	if !ok {
		return
	}

	for _, memberDN := range g.Members {
		addRingMember(data, seen, m, memberDN, targetRing, Edge{Source: memberDN, Target: g.DN(), Kind: EdgeMemberOf})
	}
}

// expandComputer adds the cached computer's groups at targetRing.
func (m *Manager) expandComputer(data *GraphData, seen map[string]int, dn string, targetRing int, parents map[string][]string) {
	c, ok := m.Computers.FindByDN(dn)
	if !ok {
		return
	}

	for _, gDN := range memberGroupDNs(c.DN(), c.Groups, parents) {
		addRingMember(data, seen, m, gDN, targetRing, Edge{Source: c.DN(), Target: gDN, Kind: EdgeMemberOf})
	}
}

func userNode(u ldap.User, ring int, expandable bool) Node {
	enabled := u.Enabled

	return Node{DN: u.DN(), Type: NodeUser, Label: u.CN(), Ring: ring, Enabled: &enabled, Expandable: expandable}
}

func groupNode(g ldap.Group, ring int, expandable bool) Node {
	count := len(g.Members)

	return Node{DN: g.DN(), Type: NodeGroup, Label: g.CN(), Ring: ring, MemberCount: &count, Expandable: expandable}
}

func computerNode(c ldap.Computer, ring int) Node {
	enabled := c.Enabled

	return Node{DN: c.DN(), Type: NodeComputer, Label: c.CN(), Ring: ring, Enabled: &enabled, Expandable: false}
}

func immediateOUFromDN(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 {
		return ""
	}

	tail := parsed.RDNs[1:]
	if len(tail[0].Attributes) == 0 || !strings.EqualFold(tail[0].Attributes[0].Type, "ou") {
		return ""
	}

	return (&goldap.DN{RDNs: tail}).String()
}

func labelForOU(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return dn
	}

	return parsed.RDNs[0].Attributes[0].Type + "=" + parsed.RDNs[0].Attributes[0].Value
}

func nodesInRing(d *GraphData, ring int) []Node {
	out := make([]Node, 0, len(d.Nodes))

	for _, n := range d.Nodes {
		if n.Ring == ring {
			out = append(out, n)
		}
	}

	return out
}

func addRingMember(data *GraphData, seen map[string]int, m *Manager, dn string, ring int, edge Edge) {
	if _, dup := seen[dn]; dup {
		if !hasEdge(data, edge) {
			data.Edges = append(data.Edges, edge)
		}

		return
	}

	if u, ok := m.Users.FindByDN(dn); ok {
		data.Nodes = append(data.Nodes, userNode(*u, ring, false))
	} else if g, ok := m.Groups.FindByDN(dn); ok {
		data.Nodes = append(data.Nodes, groupNode(*g, ring, true))
	} else if c, ok := m.Computers.FindByDN(dn); ok {
		data.Nodes = append(data.Nodes, computerNode(*c, ring))
	} else {
		return
	}

	seen[dn] = ring
	data.Edges = append(data.Edges, edge)
}

func addOU(data *GraphData, seen map[string]int, ouDN string, ring int, edge Edge) {
	if _, dup := seen[ouDN]; !dup {
		data.Nodes = append(data.Nodes, Node{DN: ouDN, Type: NodeOU, Label: labelForOU(ouDN), Ring: ring, Expandable: true})
		seen[ouDN] = ring
	}

	if !hasEdge(data, edge) {
		data.Edges = append(data.Edges, edge)
	}
}

func (m *Manager) addOUChildren(data *GraphData, seen map[string]int, ouDN string, ring int) {
	ouParsed, err := goldap.ParseDN(ouDN)
	if err != nil {
		return
	}

	for _, u := range m.Users.Get() {
		if isImmediateChildDN(ouParsed, u.DN()) {
			addContainedChild(data, seen, ouDN, userNode(u, ring, false))
		}
	}

	for _, c := range m.Computers.Get() {
		if isImmediateChildDN(ouParsed, c.DN()) {
			addContainedChild(data, seen, ouDN, computerNode(c, ring))
		}
	}
}

// isImmediateChildDN reports whether childDN sits directly below parent:
// one RDN longer, with parent's RDNs as its tail.
func isImmediateChildDN(parent *goldap.DN, childDN string) bool {
	p, err := goldap.ParseDN(childDN)
	if err != nil || len(p.RDNs) != len(parent.RDNs)+1 {
		return false
	}

	for i, rdn := range parent.RDNs {
		if !rdn.Equal(p.RDNs[i+1]) {
			return false
		}
	}

	return true
}

// addContainedChild adds child (unless already seen) plus a contains
// edge from ouDN to it.
func addContainedChild(data *GraphData, seen map[string]int, ouDN string, child Node) {
	if _, dup := seen[child.DN]; dup {
		return
	}

	data.Nodes = append(data.Nodes, child)
	seen[child.DN] = child.Ring
	data.Edges = append(data.Edges, Edge{Source: ouDN, Target: child.DN, Kind: EdgeContains})
}

// hasEdge reports whether data.Edges holds e. The builders only append to
// data.Edges, so the index catches up with the appended tail instead of
// scanning every edge per call; a member shared by many groups would make
// that scan quadratic.
func hasEdge(data *GraphData, e Edge) bool {
	if data.edgeIndex == nil || data.edgeIndexed > len(data.Edges) {
		data.edgeIndex = make(map[Edge]struct{}, len(data.Edges))
		data.edgeIndexed = 0
	}

	for _, existing := range data.Edges[data.edgeIndexed:] {
		data.edgeIndex[existing] = struct{}{}
	}

	data.edgeIndexed = len(data.Edges)
	_, ok := data.edgeIndex[e]

	return ok
}

func applyCaps(data *GraphData) {
	available := len(data.Nodes)

	// Per-ring cap: sort within each ring by (Type, Label, DN) and drop
	// beyond graphMaxNodesPerRing. Record overflow.
	buckets := map[int][]Node{}
	for _, n := range data.Nodes {
		buckets[n.Ring] = append(buckets[n.Ring], n)
	}

	truncated := false
	kept := make([]Node, 0, len(data.Nodes))

	for ring := 0; ring <= 3; ring++ {
		b, ok := buckets[ring]
		if !ok {
			continue
		}

		b, cut := capRing(b, ring)
		if cut {
			truncated = true
		}

		kept = append(kept, b...)
	}

	// Total cap: trim the tail until we're within the total budget.
	if len(kept) > graphMaxNodesTotal {
		truncated = true
		kept = kept[:graphMaxNodesTotal]
	}

	data.Nodes = kept
	data.Edges = edgesWithin(data.Edges, kept)
	data.edgeIndex, data.edgeIndexed = nil, 0
	data.Overflow = Overflow{
		Truncated: truncated,
		Rendered:  len(kept),
		Available: available,
	}
}

// capRing sorts one ring's nodes by (Type, Label, DN) and cuts them to
// the ring's cap (1 for the focus ring, graphMaxNodesPerRing otherwise).
// The bool reports whether nodes were dropped.
func capRing(b []Node, ring int) ([]Node, bool) {
	sort.Slice(b, func(i, j int) bool {
		return nodeLess(&b[i], &b[j])
	})

	ringCap := graphMaxNodesPerRing
	if ring == 0 {
		ringCap = 1
	}

	if len(b) > ringCap {
		return b[:ringCap], true
	}

	return b, false
}

// edgesWithin drops edges whose endpoints didn't survive the cap.
func edgesWithin(edges []Edge, kept []Node) []Edge {
	keptDN := make(map[string]bool, len(kept))
	for _, n := range kept {
		keptDN[n.DN] = true
	}

	filteredEdges := make([]Edge, 0, len(edges))

	for _, e := range edges {
		if keptDN[e.Source] && keptDN[e.Target] {
			filteredEdges = append(filteredEdges, e)
		}
	}

	return filteredEdges
}
