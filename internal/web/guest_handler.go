package web

// The pages and the JSON route for visitors without a sign-in. They need no
// session and read nothing but guestDirectory.

import (
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog/log"

	"github.com/netresearch/ldap-manager/internal/web/templates"
)

// guestListCap is the most entries one list shows; the search narrows it.
const guestListCap = 200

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

	r.Get("/guest", a.handleGuestList)
	r.Get("/guest/entry/:id", a.handleGuestEntry)
	r.Get("/api/guest.json", a.handleGuestJSON)
}

// loadGuests returns the snapshot for visitors. A failure is logged with its
// cause and answered without it.
func (a *App) loadGuests() (*guestSnapshot, error) {
	snapshot, err := a.guests.load()
	if err == nil && len(snapshot.entries) == 0 {
		err = errGuestEmpty
	}

	if err != nil {
		log.Warn().Err(err).Msg("anonymous browsing is unavailable")

		return nil, err
	}

	return snapshot, nil
}

// handleGuestList answers GET /guest?q=<text>: the opened entries as a table.
func (a *App) handleGuestList(c fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	snapshot, err := a.loadGuests()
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

	snapshot, err := a.loadGuests()
	if err != nil {
		return a.guestUnavailable(c)
	}

	entry, found := snapshot.find(c.Params("id"))
	if !found {
		c.Status(fiber.StatusNotFound)

		return a.renderGuestNotice(c, "Entry not found",
			"There is no such entry, or it is not open to anonymous visitors. An address of an entry is valid until the server restarts.")
	}

	vm := templates.GuestEntryVM{Label: entry.label()}
	for _, attr := range entry.attributes {
		attr.Label = a.guestLabel(attr.Name)
		vm.Attributes = append(vm.Attributes, attr)
	}

	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GuestEntry(vm).Render(c.Context(), c.Response().BodyWriter())
}

// guestJSONEntry is one entry of the JSON answer.
type guestJSONEntry struct {
	ID         string              `json:"id"`
	Attributes map[string][]string `json:"attributes"`
}

// handleGuestJSON answers GET /api/guest.json?q=<text>: the list as JSON, with
// the same scope and the same cap.
func (a *App) handleGuestJSON(c fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, directoryNoStore)

	snapshot, err := a.loadGuests()
	if err != nil {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": guestUnavailableTitle})
	}

	found := snapshot.search(c.Query("q"))
	entries := make([]guestJSONEntry, 0, min(len(found), guestListCap))

	for _, entry := range found[:min(len(found), guestListCap)] {
		values := make(map[string][]string, len(entry.attributes))

		for _, attr := range entry.attributes {
			for _, value := range attr.Values {
				if !value.Binary {
					values[attr.Name] = append(values[attr.Name], value.Text)
				}
			}
		}

		entries = append(entries, guestJSONEntry{ID: entry.id, Attributes: values})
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

	return a.renderGuestNotice(c, guestUnavailableTitle, guestUnavailableText)
}

func (a *App) renderGuestNotice(c fiber.Ctx, title, text string) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)

	return templates.GuestNotice(title, text).Render(c.Context(), c.Response().BodyWriter())
}
