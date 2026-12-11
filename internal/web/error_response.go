package web

import (
	"strings"

	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// sendError answers a failed request in the form its caller can show. A
// browser navigation (Accept: text/html, no HX-Request header) gets the
// HTML error page, with the top bar for a signed-in visitor and a link
// home for everyone. htmx swaps and fetch calls keep the short plain-text body they
// already handle.
func sendError(c fiber.Ctx, status int, title, message string) error {
	c.Status(status)
	if !wantsHTMLPage(c) {
		return c.SendString(message)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	vm := templates.ErrorPageVM{Status: status, Title: title, Message: message, SignedIn: isSignedIn(c)}

	return templates.ErrorPage(vm).Render(c.Context(), c.Response().BodyWriter())
}

// isSignedIn reports whether RequireAuth admitted this request; the error
// page then shows the top bar.
func isSignedIn(c fiber.Ctx) bool {
	dn, _ := c.Locals("userDN").(string)

	return dn != ""
}

// wantsHTMLPage reports whether the request is a browser navigation that
// should get a full page rather than a fragment or a plain-text body.
func wantsHTMLPage(c fiber.Ctx) bool {
	if c.Get("HX-Request") != "" {
		return false
	}

	return strings.Contains(c.Get(fiber.HeaderAccept), "text/html")
}
