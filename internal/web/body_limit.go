package web

import (
	"io"

	"github.com/gofiber/fiber/v3"
)

// bodyLimit is the largest request body the app accepts.
const bodyLimit = 4 * 1024

// rejectOversizedBody answers a request whose body is larger than bodyLimit
// with 413 before any handler or middleware reads the body.
//
// Without it, the server refused such a request while reading its headers
// and closed the connection with the body unread. A browser still sending
// the body got a reset and showed its own "HTTP ERROR 413" page instead of
// the app's. The server now streams request bodies (StreamRequestBody), so
// the request reaches this middleware; after the response, the server
// drains up to 256 KiB of the unread body (fasthttp's
// maxUnreadStreamBodySize) and the browser receives the page. A larger body
// still ends with the connection closed.
func rejectOversizedBody(c fiber.Ctx) error {
	switch length := c.Request().Header.ContentLength(); {
	case length > bodyLimit:
		return fiber.ErrRequestEntityTooLarge
	case length == -1:
		// A chunked body has no declared length: read at most one byte
		// past the limit to tell whether it fits.
		stream := c.Request().BodyStream()
		if stream == nil {
			break
		}
		body, err := io.ReadAll(io.LimitReader(stream, bodyLimit+1))
		if err != nil {
			return fiber.ErrBadRequest
		}
		if len(body) > bodyLimit {
			return fiber.ErrRequestEntityTooLarge
		}
		c.Request().SetBody(body)
	}

	return c.Next()
}
