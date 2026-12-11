package templates

import "context"

type readOnlyModeKey struct{}

// WithReadOnlyMode hides LDAP write controls when rendering with the returned context.
func WithReadOnlyMode(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyModeKey{}, true)
}

func directoryWritesAllowed(ctx context.Context) bool {
	readOnly, _ := ctx.Value(readOnlyModeKey{}).(bool)

	return !readOnly
}
