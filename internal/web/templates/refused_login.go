package templates

import (
	"context"
	"time"
)

type refusedLoginKey struct{}

// WithRefusedLogin makes the pages say that the directory refuses the login of
// the service account. lastRefresh is when its data was last read completely;
// zero means never.
func WithRefusedLogin(ctx context.Context, lastRefresh time.Time) context.Context {
	return context.WithValue(ctx, refusedLoginKey{}, lastRefresh)
}

func refusedLogin(ctx context.Context) (lastRefresh time.Time, refused bool) {
	lastRefresh, refused = ctx.Value(refusedLoginKey{}).(time.Time)

	return lastRefresh, refused
}

// dataAge says what the last read of the service account means for the reader.
func dataAge(lastRefresh time.Time) string {
	if lastRefresh.IsZero() {
		return "There was no complete refresh of the administrator rights yet."
	}

	return "The last complete refresh of the administrator rights was at " + formatRecordTimestamp(lastRefresh.Unix()) + "."
}
