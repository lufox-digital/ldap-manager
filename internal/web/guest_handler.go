package web

// The pages and the JSON route for visitors without a sign-in. They need no
// session and read nothing but guestDirectory.

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// guestListCap is the most entries one list shows; the search narrows it.
const guestListCap = 200

// guestCellCap is the most values one cell of the list shows; the page of the
// entry shows the others.
const guestCellCap = 5

// guestBurst requests from one address may follow each other at once; after
// that one is allowed per guestInterval. Visitors behind one NAT address share
// the count. Looking up a person takes about three requests: the list, a search
// and the entry. So the burst covers 40 people who do that in the same moment,
// and the interval 40 more each minute.
const (
	guestBurst    = 120
	guestInterval = 500 * time.Millisecond
)

const (
	guestUnavailableTitle = "Anonymous browsing is unavailable"
	guestUnavailableText  = "The directory does not answer anonymous visitors right now. Sign in to browse it, or try again later."
)

// registerGuestRoutes adds the guest routes, all of them GET. Without
// anonymous browsing there are none, and their addresses lead to the sign-in
// like every other one.
func (a *App) registerGuestRoutes(r fiber.Router) {
	if a.guests == nil {
		return
	}

	r.Get("/guest", a.limitGuests(sendTooManyRequests), a.handleGuestList)
	r.Get("/guest/entry/:id", a.limitGuests(sendTooManyRequests), a.handleGuestEntry)
	r.Get("/api/guest.json", a.limitGuests(sendTooManyRequestsJSON), a.handleGuestJSON)
}

// limitGuests limits the requests of one address to all guest routes together.
// It counts the same address as the sign-in limiter, with counters of its own.
// refuse answers what is above the limit.
func (a *App) limitGuests(refuse func(c fiber.Ctx, retryAfter time.Duration, what string) error) fiber.Handler {
	return func(c fiber.Ctx) error {
		ip := c.IP()
		if retryAfter, ok := a.guestLimiter.Allow(limiterKey(ip)); !ok {
			log.Warn().Str("ip", ip).Str("path", c.Path()).Msg("anonymous browsing: request refused by the limit per address")
			c.Set(fiber.HeaderCacheControl, directoryNoStore)

			return refuse(c, retryAfter, "requests")
		}

		return c.Next()
	}
}

// handleGuestList answers GET /guest?q=<text>: the opened entries as a table.
func (a *App) handleGuestList(c fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	snapshot, err := a.guests.load()
	if err != nil {
		return a.guestUnavailable(c)
	}

	query := strings.TrimSpace(c.Query("q"))
	found := snapshot.search(query)

	vm := templates.GuestListVM{Query: query, Total: len(found), Incomplete: snapshot.truncated}
	for _, name := range a.guests.attributes {
		vm.Columns = append(vm.Columns, a.guestLabel(name))
	}

	// The first column is the name of the entry: its first attribute, or the
	// next one with a value.
	for _, entry := range found[:min(len(found), guestListCap)] {
		vm.Rows = append(vm.Rows, templates.GuestRow{
			Label: entry.label(), URL: "/guest/entry/" + entry.id, Cells: a.guestCells(entry)[1:],
		})
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GuestList(vm).Render(c.Context(), c.Response().BodyWriter())
}

// handleGuestEntry answers GET /guest/entry/<id>.
func (a *App) handleGuestEntry(c fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	snapshot, err := a.guests.load()
	if err != nil {
		return a.guestUnavailable(c)
	}

	entry, found := snapshot.find(c.Params("id"))
	if !found {
		c.Status(fiber.StatusNotFound)

		return a.renderGuestNotice(c, templates.GuestNoticeVM{
			Title:   "Entry not found",
			Text:    "There is no such entry, or it is not open to anonymous visitors. An address of an entry is valid until the server restarts.",
			HasList: true,
		})
	}

	vm := templates.GuestEntryVM{Label: entry.label()}
	for _, attr := range entry.attributes {
		attr.Label = a.guestLabel(attr.Name)
		vm.Attributes = append(vm.Attributes, attr)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GuestEntry(vm).Render(c.Context(), c.Response().BodyWriter())
}

// guestJSONEntry is one entry of the JSON answer. Truncated names the
// attributes with values that the answer leaves out.
type guestJSONEntry struct {
	ID         string              `json:"id"`
	Attributes map[string][]string `json:"attributes"`
	Truncated  []string            `json:"truncated,omitempty"`
}

// handleGuestJSON answers GET /api/guest.json?q=<text>: the list as JSON, with
// the same scope and the same cap.
func (a *App) handleGuestJSON(c fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	snapshot, err := a.guests.load()
	if err != nil {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": guestUnavailableTitle})
	}

	found := snapshot.search(c.Query("q"))
	entries := make([]guestJSONEntry, 0, min(len(found), guestListCap))

	for _, entry := range found[:min(len(found), guestListCap)] {
		values := make(map[string][]string, len(entry.attributes))

		var truncated []string

		for _, attr := range entry.attributes {
			// JSON has no form for a binary value; it counts as left out.
			cut := attr.More > 0 || attr.MoreUnknown

			for _, value := range attr.Values {
				if value.Binary {
					cut = true
				} else {
					values[attr.Name] = append(values[attr.Name], value.Text)
				}
			}

			if cut {
				truncated = append(truncated, attr.Name)
			}
		}

		entries = append(entries, guestJSONEntry{ID: entry.id, Attributes: values, Truncated: truncated})
	}

	return c.JSON(fiber.Map{"total": len(found), "incomplete": snapshot.truncated, "entries": entries})
}

// guestCells are the values of entry, one cell per opened attribute.
func (a *App) guestCells(entry guestEntry) []templates.DirectoryAttribute {
	cells := make([]templates.DirectoryAttribute, 0, len(a.guests.attributes))

	for _, name := range a.guests.attributes {
		cell := templates.DirectoryAttribute{Name: name}

		for _, attr := range entry.attributes {
			if attr.Name == name {
				cell = attr
			}
		}

		if over := len(cell.Values) - guestCellCap; over > 0 {
			cell.Values = cell.Values[:guestCellCap]
			if !cell.MoreUnknown {
				cell.More += over
			}
		}

		cells = append(cells, cell)
	}

	return cells
}

// guestLabel is the operator's label for an attribute, else its name.
func (a *App) guestLabel(name string) string {
	if label := a.attributeLabels[strings.ToLower(name)]; label != "" {
		return label
	}

	return name
}

// guestUnavailable answers when the directory refuses the anonymous bind or
// shows nothing. It never offers another account's data.
func (a *App) guestUnavailable(c fiber.Ctx) error {
	c.Status(fiber.StatusServiceUnavailable)

	return a.renderGuestNotice(c, templates.GuestNoticeVM{Title: guestUnavailableTitle, Text: guestUnavailableText})
}

func (a *App) renderGuestNotice(c fiber.Ctx, vm templates.GuestNoticeVM) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GuestNotice(vm).Render(c.Context(), c.Response().BodyWriter())
}
