package web

import (
	"context"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowSearch is a directory whose subtree search runs until its context ends,
// as simple-ldap-go's iterator does while the server has not answered. The
// other reads answer at once.
type slowSearch struct {
	*fakeDirectory

	started chan struct{}
	ended   chan error
}

func (s *slowSearch) SearchPagedIter(ctx context.Context, _ *goldap.SearchRequest, _ uint32) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		s.started <- struct{}{}

		<-ctx.Done()

		s.ended <- context.Cause(ctx)

		yield(nil, ctx.Err())
	}
}

// listenOn serves app on a real TCP connection: app.Test has none, and only a
// real one can be closed by the client.
func listenOn(t *testing.T, app *App) string {
	t.Helper()

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = app.fiber.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() { _ = app.fiber.Shutdown() })

	return "http://" + ln.Addr().String()
}

func slowSearchApp(t *testing.T) (*slowSearch, string, []*http.Cookie) {
	t.Helper()

	f := newFakeDirectory()
	f.entries[dirOU] = dirEntry(dirOU, map[string][]string{"ou": {"users"}})
	app, cookies := directoryApp(t, f)

	app.directoryTimeout = 3 * time.Second

	slow := &slowSearch{fakeDirectory: f, started: make(chan struct{}, 4), ended: make(chan error, 4)}
	app.directoryDial = func(context.Context, string, string) (directoryReader, func(), error) {
		return slow, func() {}, nil
	}

	return slow, listenOn(t, app), cookies
}

func requestAs(ctx context.Context, t *testing.T, target string, cookies []*http.Cookie) *http.Request {
	t.Helper()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	require.NoError(t, err)

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	return req
}

// A client that waits for its answer keeps the search running, also on a
// connection that carried earlier requests.
func TestDirectory_WaitingClientKeepsTheSearch(t *testing.T) {
	slow, base, cookies := slowSearchApp(t)
	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}, Timeout: 20 * time.Second}

	resp, err := client.Do(requestAs(t.Context(), t, base+"/directory/entry?"+url.Values{"dn": {dirOU}}.Encode(), cookies))
	require.NoError(t, err)

	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	done := make(chan string, 1)

	go func() {
		target := base + "/directory/search?" + url.Values{"dn": {dirOU}, "q": {"ab"}}.Encode()

		resp, err := client.Do(requestAs(t.Context(), t, target, cookies)) //nolint:gosec // the test's own server
		if err != nil {
			done <- err.Error()

			return
		}

		_ = resp.Body.Close()
		done <- fmt.Sprint(resp.StatusCode)
	}()

	<-slow.started

	select {
	case err := <-slow.ended:
		t.Fatalf("the search ended while the client waits: %v", err)
	case <-time.After(10 * clientGoneInterval):
	}

	assert.Equal(t, "504", <-done, "the deadline ends the search")
	require.ErrorIs(t, <-slow.ended, context.DeadlineExceeded)
}

// Bytes that wait on the connection, here a second request sent before the first
// answer, count as a client that is there; they are left for the server to read.
// They hide a later disconnect, so the search then runs to its deadline.
func TestDirectory_PipelinedRequestKeepsTheSearch(t *testing.T) {
	slow, base, cookies := slowSearchApp(t)
	search := requestAs(t.Context(), t, base+"/directory/search?"+url.Values{"dn": {dirOU}, "q": {"ab"}}.Encode(), cookies)

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", search.URL.Host)
	require.NoError(t, err)
	require.NoError(t, search.Write(conn))

	<-slow.started

	require.NoError(t, requestAs(t.Context(), t, base+"/health/live", nil).Write(conn))

	select {
	case err := <-slow.ended:
		t.Fatalf("the search ended while the client waits: %v", err)
	case <-time.After(5 * clientGoneInterval):
	}

	require.NoError(t, conn.Close())
	require.ErrorIs(t, <-slow.ended, context.DeadlineExceeded)
}
