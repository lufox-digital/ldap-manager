//go:build linux || darwin || freebsd

package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A browser that aborts a search closes the connection. The search ends then,
// not at its deadline, and the next read of the session gets the slot.
func TestDirectory_AbortedSearchFreesTheSlot(t *testing.T) {
	slow, base, cookies := slowSearchApp(t)
	client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}

	ctx, abort := context.WithCancel(t.Context())
	search := base + "/directory/search?" + url.Values{"dn": {dirOU}, "q": {"ab"}}.Encode()
	failed := make(chan error, 1)

	go func() {
		resp, err := client.Do(requestAs(ctx, t, search, cookies)) //nolint:gosec // the test's own server
		if err == nil {
			_ = resp.Body.Close()
		}

		failed <- err
	}()

	<-slow.started

	aborted := time.Now()

	abort()
	require.ErrorIs(t, <-failed, context.Canceled)

	resp, err := client.Do(requestAs(t.Context(), t, base+"/directory/entry?"+url.Values{"dn": {dirOU}}.Encode(), cookies))
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	assert.Less(t, time.Since(aborted), 1500*time.Millisecond, "the entry must not wait for the deadline of the search")
	require.ErrorIs(t, <-slow.ended, errClientGone)
}
