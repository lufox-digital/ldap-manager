package templates

import (
	"net/http"
	"strconv"
)

// errorStatusText renders a status as "Error 404 · Not Found" for the
// error page eyebrow.
func errorStatusText(status int) string {
	text := http.StatusText(status)
	if text == "" {
		return "Error " + strconv.Itoa(status)
	}

	return "Error " + strconv.Itoa(status) + " · " + text
}
