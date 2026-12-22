package templates

import "context"

type guestBrowsingKey struct{}

// WithGuestBrowsing marks that visitors may browse without a sign-in; the
// sign-in page then offers it.
func WithGuestBrowsing(ctx context.Context) context.Context {
	return context.WithValue(ctx, guestBrowsingKey{}, true)
}

func guestBrowsing(ctx context.Context) bool {
	on, _ := ctx.Value(guestBrowsingKey{}).(bool)

	return on
}

// GuestRow is one entry of the guest list. Label stands in the first column and
// links to the entry; Cells hold the other columns.
type GuestRow struct {
	Label string
	URL   string
	Cells []DirectoryAttribute
}

// GuestListVM is the guest list. Total counts the matches, of which Rows holds
// the first; Incomplete is set when the directory did not deliver every entry.
type GuestListVM struct {
	Query      string
	Columns    []string
	Rows       []GuestRow
	Total      int
	Incomplete bool
}

// GuestEntryVM is one entry with the attributes open to visitors.
type GuestEntryVM struct {
	Label      string
	Attributes []DirectoryAttribute
}
