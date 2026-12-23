package templates

import "context"

type guestBrowsingKey struct{}

// WithGuestBrowsing says whether visitors may browse without a sign-in; the
// sign-in page then offers it.
func WithGuestBrowsing(ctx context.Context, on bool) context.Context {
	return context.WithValue(ctx, guestBrowsingKey{}, on)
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
// the first; Incomplete is set when not every entry was read.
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

// GuestNoticeVM says why there is nothing to show. HasList is set when the list
// is available, so the page links to it.
type GuestNoticeVM struct {
	Title   string
	Text    string
	HasList bool
}
