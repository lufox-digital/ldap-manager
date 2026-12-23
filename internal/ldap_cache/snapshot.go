package ldap_cache

// NewSnapshot reads users, groups and computers once with client and returns
// them in a new Manager. It makes one attempt per search and does not retry:
// it serves a single request, which must not wait through a backoff.
// Any failed search fails the whole snapshot.
//
// Each direct membership is on both sides, in the group's Members and in the
// member's Groups or MemberOf, whichever of them the directory recorded; see
// completeMemberships.
//
// The returned Manager runs no background refresh.
func NewSnapshot(client LDAPClient) (*Manager, error) {
	m := New(client)

	users, err := client.FindUsers()
	if err != nil {
		return nil, err
	}

	groups, err := client.FindGroups()
	if err != nil {
		return nil, err
	}

	computers, err := client.FindComputers()
	if err != nil {
		return nil, err
	}

	m.unlisted = completeMemberships(users, groups, computers)

	m.Users.setAll(users)
	m.Groups.setAll(groups)
	m.Computers.setAll(computers)

	return m, nil
}
