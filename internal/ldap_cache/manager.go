// Package ldap_cache provides efficient caching of LDAP directory data with automatic refresh capabilities.
// It maintains synchronized in-memory caches for users, groups, and computers with concurrent-safe operations.
//
// Package name uses underscore for LDAP domain clarity (ldap_cache vs ldapcache).
// nolint:revive
package ldap_cache

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/retry"
)

// LDAPClient interface defines the LDAP operations needed by the cache manager.
// This allows for easier testing with mock implementations.
type LDAPClient interface {
	FindUsers() ([]ldap.User, error)
	FindGroups() ([]ldap.Group, error)
	FindComputers() ([]ldap.Computer, error)
	CheckPasswordForSAMAccountName(samAccountName, password string) (*ldap.User, error)
	WithCredentials(dn, password string) (*ldap.LDAP, error)
}

// Manager coordinates LDAP data caching with automatic background refresh.
// It maintains separate caches for users, groups, and computers with configurable refresh intervals.
// All operations are concurrent-safe and provide immediate access to cached data.
// Includes comprehensive metrics tracking for performance monitoring and observability.
// Supports cache warming for faster startup and configurable refresh strategies.
// LDAP operations are automatically retried with exponential backoff for resilience.
type Manager struct {
	stop     chan struct{} // Channel for graceful shutdown signaling
	stopOnce sync.Once     // Ensures Stop() is idempotent
	// runDone is the Done channel of the context passed to Run. A refresh
	// stops retrying once it is closed; nil (before Run) never closes.
	runDone <-chan struct{}

	client          LDAPClient    // LDAP client for directory operations
	metrics         *Metrics      // Performance metrics and health monitoring
	refreshInterval time.Duration // Configurable refresh interval (default 30s)
	warmupComplete  atomic.Bool   // Tracks if initial cache warming is complete (concurrent-safe)
	refusedAt       atomic.Int64  // Unix nanoseconds of the last refused login, 0 after a login that worked
	triedAt         atomic.Int64  // Unix nanoseconds of the last request that TryLogin admitted after a refusal
	loginTest       func() error  // See SetLoginTest
	retryConfig     retry.Config  // Retry configuration for LDAP operations

	Users     Cache[ldap.User]     // Cached user entries with O(1) indexed lookups
	Groups    Cache[ldap.Group]    // Cached group entries with O(1) indexed lookups
	Computers Cache[ldap.Computer] // Cached computer entries with O(1) indexed lookups

	// unlisted holds the memberships of a snapshot that no member list names;
	// see OnlyInMemberOf. nil in a cache that is refreshed.
	unlistedMu sync.RWMutex
	unlisted   map[membership]struct{}
}

// FullLDAPUser represents a user with populated group memberships.
// This provides a complete view of user data including all associated groups.
type FullLDAPUser struct {
	ldap.User
	Groups []ldap.Group // All groups this user belongs to
}

// FullLDAPGroup represents a group with populated member list.
// This provides a complete view of group data including all member users.
type FullLDAPGroup struct {
	ldap.Group
	Members      []ldap.User  // All users that belong to this group
	ParentGroups []ldap.Group // All groups this group belongs to (from MemberOf)
}

// FullLDAPComputer represents a computer with populated group memberships.
// This provides a complete view of computer data including all associated groups.
type FullLDAPComputer struct {
	ldap.Computer
	Groups []ldap.Group // All groups this computer belongs to
}

// New creates a new LDAP cache manager with the provided LDAP client.
// The manager is initialized with empty caches for users, groups, and computers.
// Uses default 30-second refresh interval. Call NewWithConfig() for custom settings.
// Includes comprehensive metrics tracking for performance monitoring.
// Call Run() to start the background refresh goroutine.
func New(client LDAPClient) *Manager {
	return NewWithConfig(client, 30*time.Second)
}

// NewWithConfig creates a new LDAP cache manager with configurable refresh interval.
// The manager is initialized with empty caches and custom refresh timing.
// Includes comprehensive metrics tracking for performance monitoring.
// LDAP operations are automatically retried with exponential backoff for resilience.
// Call Run() to start the background refresh goroutine.
func NewWithConfig(client LDAPClient, refreshInterval time.Duration) *Manager {
	metrics := NewMetrics()

	return &Manager{
		stop:            make(chan struct{}),
		client:          client,
		metrics:         metrics,
		refreshInterval: refreshInterval,
		retryConfig:     retry.LDAPConfig(),
		Users:           NewCachedWithMetrics[ldap.User](metrics),
		Groups:          NewCachedWithMetrics[ldap.Group](metrics),
		Computers:       NewCachedWithMetrics[ldap.Computer](metrics),
	}
}

// Run starts the background cache refresh loop.
// It performs initial cache warming, then continues refreshing at the configured interval.
// The context is used for graceful shutdown - when canceled, the loop terminates.
// This method blocks until the context is canceled or Stop() is called.
// Should be run in a separate goroutine.
func (m *Manager) Run(ctx context.Context) {
	// Keep the context's Done channel for refresh operations.
	// Safe: Run() is called once from Listen() before any cache operations.
	m.runDone = ctx.Done()

	// Use configurable refresh interval
	t := time.NewTicker(m.refreshInterval)
	defer t.Stop()

	// Perform initial cache warming with logging
	log.Info().Msg("Starting LDAP cache warming...")
	m.WarmupCache()

	log.Info().Dur("interval", m.refreshInterval).Msg("LDAP cache warmed up, starting refresh loop")

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("LDAP cache stopping (context canceled)")

			return
		case <-m.stop:
			log.Info().Msg("LDAP cache stopped")

			return
		case <-t.C:
			m.Refresh()
		}
	}
}

// Stop gracefully shuts down the background refresh loop.
// It closes the stop channel to signal Run() to terminate the refresh cycle.
// Safe to call multiple times; subsequent calls are no-ops due to sync.Once.
func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stop)
	})
}

// WarmupCache performs initial cache population with enhanced logging and error handling.
// This ensures the cache is fully populated before serving requests.
// Sets warmupComplete flag to indicate readiness for normal operations.
func (m *Manager) WarmupCache() {
	log.Info().Msg("Starting cache warmup process...")
	startTime := time.Now()

	type warmupResult struct {
		name  string
		count int
		err   error
	}

	results := make(chan warmupResult, 3)

	// Warm up users cache. It runs alone: after a refused login the other two
	// find the refresh paused and send none.
	if err := m.RefreshUsers(); err != nil {
		results <- warmupResult{"users", 0, err}
	} else {
		results <- warmupResult{"users", m.Users.Count(), nil}
	}

	// Warm up groups cache
	go func() {
		if err := m.RefreshGroups(); err != nil {
			results <- warmupResult{"groups", 0, err}
		} else {
			results <- warmupResult{"groups", m.Groups.Count(), nil}
		}
	}()

	// Warm up computers cache
	go func() {
		if err := m.RefreshComputers(); err != nil {
			results <- warmupResult{"computers", 0, err}
		} else {
			results <- warmupResult{"computers", m.Computers.Count(), nil}
		}
	}()

	// Collect results
	totalEntities := 0
	hasErrors := false
	for range 3 {
		result := <-results
		switch {
		case errors.Is(result.err, errRefreshPaused):
			hasErrors = true
		case result.err != nil:
			log.Error().Err(result.err).Str("cache", result.name).Msg("Failed to warm up cache")
			m.metrics.RecordRefreshError()
			hasErrors = true
		default:
			log.Debug().Str("cache", result.name).Int("count", result.count).Msg("Cache warmed up successfully")
			totalEntities += result.count
		}
	}

	duration := time.Since(startTime)

	if !hasErrors {
		m.warmupComplete.Store(true)
		m.metrics.RecordRefreshComplete(startTime, m.Users.Count(), m.Groups.Count(), m.Computers.Count())
		log.Info().
			Int("total_entities", totalEntities).
			Dur("duration", duration).
			Msg("Cache warmup completed successfully")
	} else {
		log.Warn().
			Int("total_entities", totalEntities).
			Dur("duration", duration).
			Msg("Cache warmup completed with errors")
	}
}

// IsWarmedUp returns true once the warm-up or a later refresh has read everything.
// Used to determine if the cache is ready to serve requests optimally.
func (m *Manager) IsWarmedUp() bool {
	return m.warmupComplete.Load()
}

// refreshContext returns the context for one refresh. It is cancelled
// when the context passed to Run is cancelled, so retries stop on
// shutdown; callers must call the returned cancel function.
func (m *Manager) refreshContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())

	if done := m.runDone; done != nil {
		select {
		case <-done:
			cancel()

			return ctx, cancel
		default:
		}

		go func() {
			select {
			case <-done:
				cancel()
			case <-ctx.Done():
			}
		}()
	}

	return ctx, cancel
}

// RefreshUsers fetches all users from LDAP and updates the user cache.
// Uses retry logic with exponential backoff for resilience against transient failures.
// Returns an error if all retry attempts fail, otherwise replaces the entire user cache.
func (m *Manager) RefreshUsers() error {
	users, err := read(m, m.client.FindUsers)
	if err != nil {
		return err
	}

	m.Users.setAll(users)

	return nil
}

// RefreshGroups fetches all groups from LDAP and updates the group cache.
// Uses retry logic with exponential backoff for resilience against transient failures.
// Returns an error if all retry attempts fail, otherwise replaces the entire group cache.
func (m *Manager) RefreshGroups() error {
	groups, err := read(m, m.client.FindGroups)
	if err != nil {
		return err
	}

	m.Groups.setAll(groups)

	return nil
}

// RefreshComputers fetches all computers from LDAP and updates the computer cache.
// Uses retry logic with exponential backoff for resilience against transient failures.
// Returns an error if all retry attempts fail, otherwise replaces the entire computer cache.
func (m *Manager) RefreshComputers() error {
	computers, err := read(m, m.client.FindComputers)
	if err != nil {
		return err
	}

	m.Computers.setAll(computers)

	return nil
}

// Refresh updates all caches (users, groups, computers) from LDAP.
// Individual failures are logged as errors but don't stop other cache updates.
// A refused login ends the refresh and pauses it; see refreshPaused.
// This method is called automatically by the background refresh loop.
// Records comprehensive metrics for monitoring and observability.
func (m *Manager) Refresh() {
	if m.refreshPaused() {
		return
	}

	startTime := m.metrics.RecordRefreshStart()
	hasErrors := false

	if err := m.RefreshUsers(); err != nil {
		log.Error().Err(err).Msg("Failed to refresh users cache")
		m.metrics.RecordRefreshError()
		hasErrors = true
	}

	if m.refreshPaused() {
		return
	}

	if err := m.RefreshGroups(); err != nil {
		log.Error().Err(err).Msg("Failed to refresh groups cache")
		m.metrics.RecordRefreshError()
		hasErrors = true
	}

	if m.refreshPaused() {
		return
	}

	if err := m.RefreshComputers(); err != nil {
		log.Error().Err(err).Msg("Failed to refresh computers cache")
		m.metrics.RecordRefreshError()
		hasErrors = true
	}

	// Record successful completion metrics
	if !hasErrors {
		m.warmupComplete.Store(true)
		m.metrics.RecordRefreshComplete(startTime,
			m.Users.Count(), m.Groups.Count(), m.Computers.Count())
	}

	log.Debug().Msgf("Refreshed LDAP cache with %d users, %d groups and %d computers",
		m.Users.Count(), m.Groups.Count(), m.Computers.Count())
}

// FindUsers returns all cached users, optionally filtering out disabled users.
// When showDisabled is true, returns all users including disabled ones.
// When false, returns only enabled users. Uses efficient filtering on cached data.
//
// Also excludes any DN present in the Computers cache. Active Directory's
// `objectClass=user` filter matches computer accounts too (computers inherit
// from user in the AD schema), and simple-ldap-go's FindUsers uses that
// broad filter. Without this exclusion the /users list shows machine
// accounts alongside real users on AD-backed deployments.
func (m *Manager) FindUsers(showDisabled bool) []ldap.User {
	return m.Users.Filter(func(u ldap.User) bool {
		if _, isComputer := m.Computers.FindByDN(u.DN()); isComputer {
			return false
		}

		return showDisabled || u.Enabled
	})
}

// FindUserByDN finds a user by their Distinguished Name (DN) in the cache.
// Returns the user if found, or ErrUserNotFound if no matching user exists.
// This is now an O(1) operation using hash-based index lookup for optimal performance.
func (m *Manager) FindUserByDN(dn string) (*ldap.User, error) {
	user, found := m.Users.FindByDN(dn)
	if !found {
		return nil, ldap.ErrUserNotFound
	}

	return user, nil
}

// FindUserBySAMAccountName finds a user by their SAMAccountName in the cache.
// Returns the user if found, or ErrUserNotFound if no matching user exists.
// This is now an O(1) operation using hash-based index lookup for optimal performance.
// Provides significant performance improvement over the previous O(n) linear search.
func (m *Manager) FindUserBySAMAccountName(samAccountName string) (*ldap.User, error) {
	user, found := m.Users.FindBySAMAccountName(samAccountName)
	if !found {
		return nil, ldap.ErrUserNotFound
	}

	return user, nil
}

// FindGroups returns all cached groups from the LDAP directory.
// Provides immediate access to group data without LDAP queries.
func (m *Manager) FindGroups() []ldap.Group {
	return m.Groups.Get()
}

// FindGroupByDN finds a group by its Distinguished Name (DN) in the cache.
// Returns the group if found, or ErrGroupNotFound if no matching group exists.
// This is now an O(1) operation using hash-based index lookup for optimal performance.
func (m *Manager) FindGroupByDN(dn string) (*ldap.Group, error) {
	group, found := m.Groups.FindByDN(dn)

	if !found {
		return nil, ldap.ErrGroupNotFound
	}

	return group, nil
}

// FindComputers returns all cached computers, optionally filtering out disabled computers.
// When showDisabled is true, returns all computers including disabled ones.
// When false, returns only enabled computers. Uses efficient filtering on cached data.
func (m *Manager) FindComputers(showDisabled bool) []ldap.Computer {
	if !showDisabled {
		return m.Computers.Filter(func(c ldap.Computer) bool {
			return c.Enabled
		})
	}

	return m.Computers.Get()
}

// FindComputerByDN finds a computer by its Distinguished Name (DN) in the cache.
// Returns the computer if found, or ErrComputerNotFound if no matching computer exists.
// This is now an O(1) operation using hash-based index lookup for optimal performance.
func (m *Manager) FindComputerByDN(dn string) (*ldap.Computer, error) {
	computer, found := m.Computers.FindByDN(dn)
	if !found {
		return nil, ldap.ErrComputerNotFound
	}

	return computer, nil
}

// FindComputerBySAMAccountName finds a computer by its SAMAccountName in the cache.
// Returns the computer if found, or ErrComputerNotFound if no matching computer exists.
// This is an O(1) operation using hash-based index lookup for optimal performance.
// Provides significant performance improvement for computer lookups by account name.
func (m *Manager) FindComputerBySAMAccountName(samAccountName string) (*ldap.Computer, error) {
	computer, found := m.Computers.FindBySAMAccountName(samAccountName)
	if !found {
		return nil, ldap.ErrComputerNotFound
	}

	return computer, nil
}

// PopulateGroupsForUser creates a FullLDAPUser with populated group memberships.
// Takes a user and finds all groups where the user is a member.
// This implementation iterates through all cached groups to find membership,
// which works correctly even when OpenLDAP's memberOf overlay is not enabled.
// Returns a complete user object with expanded group information.
func (m *Manager) PopulateGroupsForUser(user *ldap.User) *FullLDAPUser {
	return PopulateGroupsForUserFromData(user, m.Groups.Get())
}

// PopulateUsersForGroup creates a FullLDAPGroup with populated member list.
// Takes a group and resolves all member DNs to full user objects from the cache.
// Also resolves parent groups (see ParentGroupDNs).
// When showDisabled is false, filters out disabled users from membership.
// Returns a complete group object with expanded member and parent group information.
func (m *Manager) PopulateUsersForGroup(group *ldap.Group, showDisabled bool) *FullLDAPGroup {
	return PopulateUsersForGroupFromData(group, m.Users.Get(), m.Groups.Get(), showDisabled)
}

// PopulateGroupsForComputer creates a FullLDAPComputer with populated group memberships.
// Takes a computer and finds all groups where the computer is a member.
// This implementation iterates through all cached groups to find membership,
// which works correctly even when OpenLDAP's memberOf overlay is not enabled.
// Returns a complete computer object with expanded group information.
func (m *Manager) PopulateGroupsForComputer(computer *ldap.Computer) *FullLDAPComputer {
	return PopulateGroupsForComputerFromData(computer, m.Groups.Get())
}

// OnAddUserToGroup updates cache when a user, a computer or a group is added to
// a group. Synchronizes the entries of the member and of the group to maintain
// consistency.
// Should be called after successful LDAP operations to keep cache current.
func (m *Manager) OnAddUserToGroup(userDN, groupDN string) {
	// The cache keeps its own copy: a DN from a form can lie in the memory of the
	// request, which the next request overwrites.
	userDN, groupDN = strings.Clone(userDN), strings.Clone(groupDN)

	m.forgetUnlisted(userDN, groupDN)

	// A snapshot can be older than the directory and already hold the
	// membership, so the change is added only once.
	m.Users.update(func(user *ldap.User) {
		if sameDN(user.DN(), userDN) && !hasDN(user.Groups, groupDN) {
			user.Groups = append(user.Groups, groupDN)
		}
	})

	m.Computers.update(func(computer *ldap.Computer) {
		if sameDN(computer.DN(), userDN) && !hasDN(computer.Groups, groupDN) {
			computer.Groups = append(computer.Groups, groupDN)
		}
	})

	m.Groups.update(func(group *ldap.Group) {
		switch {
		case sameDN(group.DN(), groupDN):
			if !hasDN(group.Members, userDN) {
				group.Members = append(group.Members, userDN)
			}
		case sameDN(group.DN(), userDN):
			// The member is a nested group; directories that fill memberOf
			// list the new parent there.
			if !hasDN(group.MemberOf, groupDN) {
				group.MemberOf = append(group.MemberOf, groupDN)
			}
		}
	})
}

// OnRemoveUserFromGroup updates cache when a user, a computer or a group is
// removed from a group. Synchronizes the entries of the member and of the group
// to maintain consistency.
// Should be called after successful LDAP operations to keep cache current.
func (m *Manager) OnRemoveUserFromGroup(userDN, groupDN string) {
	m.forgetUnlisted(userDN, groupDN)

	m.Users.update(func(user *ldap.User) {
		if !sameDN(user.DN(), userDN) {
			return
		}

		user.Groups = withoutDN(user.Groups, groupDN)
	})

	m.Computers.update(func(computer *ldap.Computer) {
		if sameDN(computer.DN(), userDN) {
			computer.Groups = withoutDN(computer.Groups, groupDN)
		}
	})

	m.Groups.update(func(group *ldap.Group) {
		switch {
		case sameDN(group.DN(), groupDN):
			group.Members = withoutDN(group.Members, userDN)
		case sameDN(group.DN(), userDN):
			// The member is a nested group; drop the parent from its memberOf.
			group.MemberOf = withoutDN(group.MemberOf, groupDN)
		}
	})
}

// withoutDN returns list without dn, compared as in sameDN: the service
// account's cache keeps the spelling of the directory, and a removed
// administrator must not stay in it. It builds a new slice instead of
// shifting list in place: entries handed out by Cache.Get and FindByDN
// share their slices' backing arrays with the cache, and a reader still
// holding one must keep seeing what it read.
func withoutDN(list []string, dn string) []string {
	if !hasDN(list, dn) {
		return list
	}

	out := make([]string, 0, len(list)-1)
	for _, v := range list {
		if !sameDN(v, dn) {
			out = append(out, v)
		}
	}

	return out
}

// OnDeleteUser drops a user entry from the cache by DN and scrubs any
// group membership references that point at it. Call after a successful
// LDAP delete. Idempotent: no-op if the user isn't cached.
//
// The group-membership scrub is a full scan over Groups since there is
// no reverse index from user DN → group DN list. For typical bulk
// operations (tens of deletions, hundreds of groups) this is fine; a
// reverse index would only pay off for larger directories.
func (m *Manager) OnDeleteUser(userDN string) {
	m.Users.remove(userDN)

	m.Groups.update(func(group *ldap.Group) {
		group.Members = withoutDN(group.Members, userDN)
	})
}

// OnDeleteGroup drops a group entry from the cache by DN and scrubs the
// references to it from every cached user, computer and group. See
// OnDeleteUser for the iteration-cost rationale.
func (m *Manager) OnDeleteGroup(groupDN string) {
	m.Groups.remove(groupDN)

	m.Users.update(func(user *ldap.User) {
		user.Groups = withoutDN(user.Groups, groupDN)
	})

	m.Computers.update(func(computer *ldap.Computer) {
		computer.Groups = withoutDN(computer.Groups, groupDN)
	})

	m.Groups.update(func(group *ldap.Group) {
		group.Members = withoutDN(group.Members, groupDN)
		group.MemberOf = withoutDN(group.MemberOf, groupDN)
	})
}

// OnDeleteComputer drops a computer entry from the cache by DN and
// scrubs any group Members reference pointing at it. Computer group
// memberships are derived at display time by scanning ldap.Group.Members
// for the computer DN (see PopulateGroupsForComputerFromData), so those
// reverse references have to be removed or the group member count and
// the drawer's members list stay stale until the next full Refresh.
func (m *Manager) OnDeleteComputer(computerDN string) {
	m.Computers.remove(computerDN)

	m.Groups.update(func(group *ldap.Group) {
		group.Members = withoutDN(group.Members, computerDN)
	})
}

// OnDisableUser flips the Enabled bit on the cached user to false so
// the UI reflects the disabled state immediately after a successful
// LDAP userAccountControl mutation, without waiting for the next
// background Refresh to rediscover it via the readonly bind.
//
// Uses Cache.updateByDN for O(1) lookup via dnIndex instead of a full
// linear scan over every cached user.
func (m *Manager) OnDisableUser(userDN string) {
	m.Users.updateByDN(userDN, func(user *ldap.User) {
		user.Enabled = false
	})
}

// OnDisableComputer is the OnDisableUser analogue for machine accounts.
func (m *Manager) OnDisableComputer(computerDN string) {
	m.Computers.updateByDN(computerDN, func(computer *ldap.Computer) {
		computer.Enabled = false
	})
}

// PopulateGroupsForUserFromData creates a FullLDAPUser with populated group memberships
// using provided data instead of cache. Works identically to PopulateGroupsForUser
// but operates on explicit slices rather than the cache.
func PopulateGroupsForUserFromData(user *ldap.User, allGroups []ldap.Group) *FullLDAPUser {
	full := &FullLDAPUser{
		User:   *user,
		Groups: make([]ldap.Group, 0),
	}

	userDN := user.DN()

	for _, group := range allGroups {
		if slices.Contains(group.Members, userDN) {
			full.Groups = append(full.Groups, group)
		}
	}

	return full
}

// PopulateMembersForGroupFromData resolves a group's Members DN list against a
// user slice, returning a FullLDAPGroup with []ldap.User. Missing members are
// silently skipped. Unlike PopulateUsersForGroupFromData this does not populate
// ParentGroups or filter by Enabled — it is the minimal helper the group
// drawer view-model needs (spec §6.2).
func PopulateMembersForGroupFromData(group *ldap.Group, users []ldap.User) *FullLDAPGroup {
	if group == nil {
		return nil
	}

	resolved := make([]ldap.User, 0, len(group.Members))

	usersByDN := make(map[string]*ldap.User, len(users))
	for i := range users {
		usersByDN[users[i].DN()] = &users[i]
	}

	for _, memberDN := range group.Members {
		if u, ok := usersByDN[memberDN]; ok {
			resolved = append(resolved, *u)
		}
	}

	return &FullLDAPGroup{
		Group:        *group,
		Members:      resolved,
		ParentGroups: make([]ldap.Group, 0),
	}
}

// PopulateUsersForGroupFromData creates a FullLDAPGroup with populated member list
// using provided data instead of cache. Works identically to PopulateUsersForGroup
// but operates on explicit slices rather than the cache.
func PopulateUsersForGroupFromData(
	group *ldap.Group, allUsers []ldap.User, allGroups []ldap.Group, showDisabled bool,
) *FullLDAPGroup {
	full := &FullLDAPGroup{
		Group:        *group,
		Members:      make([]ldap.User, 0),
		ParentGroups: make([]ldap.Group, 0),
	}

	// Build a map for O(1) user lookups by DN
	usersByDN := make(map[string]*ldap.User, len(allUsers))
	for i := range allUsers {
		usersByDN[allUsers[i].DN()] = &allUsers[i]
	}

	for _, memberDN := range group.Members {
		if user, ok := usersByDN[memberDN]; ok {
			if !showDisabled && !user.Enabled {
				continue
			}

			full.Members = append(full.Members, *user)
		}
	}

	// Build a map for O(1) group lookups by DN
	groupsByDN := make(map[string]*ldap.Group, len(allGroups))
	for i := range allGroups {
		groupsByDN[allGroups[i].DN()] = &allGroups[i]
	}

	for _, parentDN := range ParentGroupDNs(group, allGroups) {
		if parentGroup, ok := groupsByDN[parentDN]; ok {
			full.ParentGroups = append(full.ParentGroups, *parentGroup)
		}
	}

	return full
}

// ParentGroupDNs returns the DNs of the groups that group is a member of:
// its memberOf values, then every group in allGroups whose member list
// names it, each DN once. OpenLDAP fills memberOf only with the memberof
// overlay; the parents' member lists record the nesting on every directory.
func ParentGroupDNs(group *ldap.Group, allGroups []ldap.Group) []string {
	return MemberGroupDNs(group.DN(), group.MemberOf, allGroups)
}

// MemberGroupDNs returns the DNs of the groups the entry dn belongs to: its
// memberOf values, then every group in allGroups whose member list names
// dn, each DN once. Both sources are read because each can miss
// memberships the other records: OpenLDAP fills memberOf only with the
// memberof overlay, and a group's member list is empty when the reading bind
// may not read it.
func MemberGroupDNs(dn string, memberOf []string, allGroups []ldap.Group) []string {
	var fromLists []string

	for i := range allGroups {
		if slices.Contains(allGroups[i].Members, dn) {
			fromLists = append(fromLists, allGroups[i].DN())
		}
	}

	return unionDNs(memberOf, fromLists)
}

// memberGroupIndex maps each member DN to the DNs of the groups whose member
// list names it, in the order of groups. Graph builds look up many entries
// against one group list, so they build it once instead of scanning every
// group per entry.
func memberGroupIndex(groups []ldap.Group) map[string][]string {
	idx := make(map[string][]string)

	for i := range groups {
		groupDN := groups[i].DN()
		for _, memberDN := range groups[i].Members {
			idx[memberDN] = append(idx[memberDN], groupDN)
		}
	}

	return idx
}

// memberGroupDNs is MemberGroupDNs against a prebuilt memberGroupIndex.
func memberGroupDNs(dn string, memberOf []string, idx map[string][]string) []string {
	return unionDNs(memberOf, idx[dn])
}

// MemberGroupLookup answers MemberGroupDNs for many entries against one
// group list. It indexes the member lists once, so each lookup costs a map
// read instead of a scan over every group.
type MemberGroupLookup struct {
	idx map[string][]string
}

// NewMemberGroupLookup indexes the member lists of groups.
func NewMemberGroupLookup(groups []ldap.Group) MemberGroupLookup {
	return MemberGroupLookup{idx: memberGroupIndex(groups)}
}

// GroupDNs returns what MemberGroupDNs(dn, memberOf, groups) returns for the
// groups the lookup was built from.
func (l MemberGroupLookup) GroupDNs(dn string, memberOf []string) []string {
	return memberGroupDNs(dn, memberOf, l.idx)
}

// unionDNs returns memberOf followed by fromLists, each DN once.
func unionDNs(memberOf, fromLists []string) []string {
	seen := make(map[string]struct{}, len(memberOf)+len(fromLists))
	out := make([]string, 0, len(memberOf)+len(fromLists))

	for _, list := range [][]string{memberOf, fromLists} {
		for _, groupDN := range list {
			if _, dup := seen[groupDN]; dup {
				continue
			}

			seen[groupDN] = struct{}{}
			out = append(out, groupDN)
		}
	}

	return out
}

// PopulateGroupsForComputerFromData creates a FullLDAPComputer with populated group memberships
// using provided data instead of cache. Works identically to PopulateGroupsForComputer
// but operates on explicit slices rather than the cache.
func PopulateGroupsForComputerFromData(computer *ldap.Computer, allGroups []ldap.Group) *FullLDAPComputer {
	full := &FullLDAPComputer{
		Computer: *computer,
		Groups:   make([]ldap.Group, 0),
	}

	computerDN := computer.DN()

	for _, group := range allGroups {
		if slices.Contains(group.Members, computerDN) {
			full.Groups = append(full.Groups, group)
		}
	}

	return full
}

// GetMetrics returns the current cache metrics for monitoring and observability.
// Provides comprehensive statistics about cache performance, health, and operations.
func (m *Manager) GetMetrics() *Metrics {
	return m.metrics
}

// GetHealthCheck returns a summary of cache health and performance metrics.
// Useful for health check endpoints and monitoring dashboards.
// While the login of the client is refused, the cache is degraded at best.
func (m *Manager) GetHealthCheck() SummaryStats {
	stats := m.metrics.GetSummaryStats()
	if _, refused := m.LoginRefused(); refused && m.metrics.GetHealthStatus() == HealthHealthy {
		stats.HealthStatus = "degraded"
	}

	return stats
}

// IsHealthy returns true if the cache system is operating normally.
// That is so when the last refresh was complete and the directory has not refused the login since.
func (m *Manager) IsHealthy() bool {
	return m.refusedAt.Load() == 0 && m.metrics.GetHealthStatus() == HealthHealthy
}
