package web

// HTTP handlers for group modification endpoints. The read-only list and
// detail pages are served by the V2 handlers in groups_v2_handler.go. This
// file retains only the POST handler and its helpers.

import (
	"net/url"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
)

type groupModifyForm struct {
	AddUser     *string `form:"adduser"`
	RemoveUser  *string `form:"removeuser"`
	AddChild    *string `form:"addchild"`  // DN of a group to add as a child (member) of this group
	AddParent   *string `form:"addparent"` // DN of a group to add THIS group to as a parent
	RemoveChild *string `form:"removechild"`
	// DN of a parent group to remove THIS group from. Posted to this group's
	// own URL, so the response renders this group, not the parent.
	RemoveParent *string `form:"removeparent"`
}

// groupModifyHandler applies an add/remove-user / add/remove-child /
// add/remove-parent action. On success with HX-Request it re-renders the drawer
// fragment so the updated membership shows inline; on failure the same
// fragment carries vm.FlashError so the drawer surfaces the humanised
// LDAP error banner (drawer__flash--error). Non-HX requests redirect
// to the V2 group detail page without a UI flash — the failure is still
// captured in the server log.
//
//nolint:dupl // Similar to userModifyHandler but operates on different entities with different forms
func (a *App) groupModifyHandler(c fiber.Ctx) error {
	groupDN, err := url.PathUnescape(c.Params("*"))
	if err != nil {
		return handle500(c, err)
	}

	detailURL := "/groups/" + url.PathEscape(groupDN)

	form := groupModifyForm{}
	if err := c.Bind().Body(&form); err != nil {
		return handle500(c, err)
	}

	if form.RemoveUser == nil && form.AddUser == nil &&
		form.AddChild == nil && form.AddParent == nil && form.RemoveChild == nil && form.RemoveParent == nil {
		return c.Redirect().To(detailURL)
	}

	flashErr := noChoiceMessage
	if !hasBlankChoice(form.AddUser, form.RemoveUser, form.AddChild, form.AddParent, form.RemoveChild, form.RemoveParent) {
		userLDAP, err := a.getUserLDAP(c)
		if err != nil {
			return handle500(c, err)
		}
		defer func() { _ = userLDAP.Close() }()

		flashErr = ""
		if err := a.performGroupModification(c, userLDAP, &form, groupDN); err != nil {
			log.Warn().Err(err).Str("groupDN", groupDN).Msg("failed to modify group")
			flashErr = humaniseLDAPError(err)
		} else {
			a.invalidateTemplateCacheOnModification()
		}
	}

	if c.Get("HX-Request") == "true" {
		viewerDN := GetUserDN(c)

		vm, ok := a.buildGroupDrawerVM(viewerDirectoryFor(c), groupDN, viewerDN)
		if !ok {
			return c.Redirect().To(detailURL)
		}

		vm.CSRFToken = a.GetCSRFToken(c)
		vm.FlashError = flashErr

		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

		return groupEditResponse(c, vm).Render(c.Context(), c.Response().BodyWriter())
	}

	return c.Redirect().To(detailURL)
}

// filterUnassignedUsers returns users not in the given group.
func filterUnassignedUsers(allUsers []ldap.User, group *ldap_cache.FullLDAPGroup) []ldap.User {
	memberDNS := make(map[string]struct{}, len(group.Members))
	for _, member := range group.Members {
		memberDNS[member.DN()] = struct{}{}
	}

	result := make([]ldap.User, 0)

	for _, u := range allUsers {
		if _, isMember := memberDNS[u.DN()]; !isMember {
			result = append(result, u)
		}
	}

	return result
}

// findGroupByDN searches for a group by DN in a slice.
func findGroupByDN(groups []ldap.Group, dn string) *ldap.Group {
	for i := range groups {
		if groups[i].DN() == dn {
			return &groups[i]
		}
	}

	return nil
}

// performGroupModification handles the actual LDAP group modification operation.
// AD and OpenLDAP both store nested-group membership in the same `member`
// attribute as user membership, so AddUserToGroup / RemoveUserFromGroup
// work transparently for group-to-group edges: adding a group's DN as the
// "user" argument creates a parent→child edge; doing the reverse (this
// group's DN as the member, target group as the parent) links THIS group
// UP the hierarchy.
func (a *App) performGroupModification(
	c fiber.Ctx, ldapClient *ldap.LDAP, form *groupModifyForm, groupDN string,
) error {
	switch {
	case form.AddUser != nil:
		if err := a.newMembershipWriter(ldapClient).add(c.Context(), *form.AddUser, groupDN); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnAddUserToGroup(*form.AddUser, groupDN) })
	case form.RemoveUser != nil:
		if err := ldapClient.RemoveUserFromGroup(*form.RemoveUser, groupDN); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnRemoveUserFromGroup(*form.RemoveUser, groupDN) })
	case form.AddChild != nil:
		// Add the child group as a member of THIS group.
		if err := a.newMembershipWriter(ldapClient).add(c.Context(), *form.AddChild, groupDN); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnAddUserToGroup(*form.AddChild, groupDN) })
	case form.RemoveChild != nil:
		if err := ldapClient.RemoveUserFromGroup(*form.RemoveChild, groupDN); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnRemoveUserFromGroup(*form.RemoveChild, groupDN) })
	case form.AddParent != nil:
		// Add THIS group as a member of the target parent group.
		if err := a.newMembershipWriter(ldapClient).add(c.Context(), groupDN, *form.AddParent); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnAddUserToGroup(groupDN, *form.AddParent) })
	case form.RemoveParent != nil:
		// Remove THIS group from the member list of the parent group.
		if err := ldapClient.RemoveUserFromGroup(groupDN, *form.RemoveParent); err != nil {
			return err
		}

		a.applyDirectoryChange(c, func(m *ldap_cache.Manager) { m.OnRemoveUserFromGroup(groupDN, *form.RemoveParent) })
	}

	return nil
}
