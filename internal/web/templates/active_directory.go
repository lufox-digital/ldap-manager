package templates

import "context"

type activeDirectoryKey struct{}

// WithActiveDirectory shows the controls that need Active Directory (bulk
// Disable) when rendering with the returned context.
func WithActiveDirectory(ctx context.Context) context.Context {
	return context.WithValue(ctx, activeDirectoryKey{}, true)
}

func directoryIsActiveDirectory(ctx context.Context) bool {
	isAD, _ := ctx.Value(activeDirectoryKey{}).(bool)

	return isAD
}
