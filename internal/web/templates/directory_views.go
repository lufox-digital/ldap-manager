package templates

import (
	"context"
	"net/url"

	"github.com/a-h/templ"
)

type directoryViewsKey struct{}

// NavView is one extra navigation entry: the operator's directory view.
type NavView struct {
	ID    string
	Label string
}

// WithDirectoryViews marks the request with the operator's directory views, so
// the top navigation lists them after "Directory".
func WithDirectoryViews(ctx context.Context, views []NavView) context.Context {
	return context.WithValue(ctx, directoryViewsKey{}, views)
}

func directoryViews(ctx context.Context) []NavView {
	views, _ := ctx.Value(directoryViewsKey{}).([]NavView)

	return views
}

// DirectoryViewPath is the address of the page of the view with this ID.
func DirectoryViewPath(id string) string {
	return "/directory/views/" + url.PathEscape(id)
}

func directoryViewHref(id string) templ.SafeURL {
	return templ.SafeURL(DirectoryViewPath(id))
}
