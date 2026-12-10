package web

import (
	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// swapsIntoListDrawer reports whether an htmx request swaps its response
// into the list page drawer, <aside id="drawer">. htmx sends the target's
// id as HX-Target; the aside of the full-page detail view has no id, so an
// edit made there sends none.
func swapsIntoListDrawer(c fiber.Ctx) bool {
	return c.Get("HX-Target") == "drawer"
}

// userEditResponse is the fragment an htmx edit of a user gets back: the
// drawer variant for the list page drawer, and the full-page variant, which
// keeps the page's h1, for the detail view.
func userEditResponse(c fiber.Ctx, vm templates.UserDrawerVM) templ.Component {
	if swapsIntoListDrawer(c) {
		return templates.UserDrawerFragment(vm)
	}

	return templates.UserDetailFragment(vm)
}

// groupEditResponse is userEditResponse for groups.
func groupEditResponse(c fiber.Ctx, vm templates.GroupDrawerVM) templ.Component {
	if swapsIntoListDrawer(c) {
		return templates.GroupDrawerFragment(vm)
	}

	return templates.GroupDetailFragment(vm)
}
