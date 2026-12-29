package ldap_cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/netresearch/ldap-manager/internal/retry"
)

// Cancelling the context passed to Run ends a refresh that is waiting
// between retries, so Run returns instead of sitting out the backoff.
func TestRun_CancelStopsRetryingRefresh(t *testing.T) {
	client := &mockLDAPClient{
		findUsersError:     errors.New("ldap down"),
		findGroupsError:    errors.New("ldap down"),
		findComputersError: errors.New("ldap down"),
	}
	m := New(client)
	m.retryConfig = retry.Config{MaxAttempts: 5, InitialDelay: time.Minute, MaxDelay: time.Minute, Multiplier: 1}

	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan struct{})

	go func() {
		m.Run(ctx)
		close(returned)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		client.mu.Lock()
		calls := client.callCounts.findUsers
		client.mu.Unlock()

		if calls > 0 {
			break
		}

		if time.Now().After(deadline) {
			t.Fatal("Run never attempted the first user refresh")
		}

		time.Sleep(10 * time.Millisecond)
	}

	cancel()

	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s after its context was cancelled")
	}

	client.mu.Lock()
	defer client.mu.Unlock()

	if client.callCounts.findUsers != 1 {
		t.Errorf("FindUsers called %d times, want 1 (no retry after cancel)", client.callCounts.findUsers)
	}
}

// A refresh after Run's context is already cancelled makes no attempt,
// as when the cancelled context itself was handed to the retry loop.
func TestRefresh_AfterRunContextCancelledMakesNoAttempt(t *testing.T) {
	client := &mockLDAPClient{}
	m := New(client)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx)

	client.mu.Lock()
	before := client.callCounts.findUsers
	client.mu.Unlock()

	if err := m.RefreshUsers(); !errors.Is(err, context.Canceled) {
		t.Fatalf("RefreshUsers() error = %v, want context.Canceled", err)
	}

	client.mu.Lock()
	defer client.mu.Unlock()

	if got := client.callCounts.findUsers - before; got != 0 {
		t.Errorf("FindUsers called %d times after cancel, want 0", got)
	}
}

// The test of the login after a refusal is an attempt too.
func TestRefresh_AfterRunContextCancelledTestsNoLogin(t *testing.T) {
	m := New(&mockLDAPClient{})

	tests := 0
	m.SetLoginTest(func() error {
		tests++

		return errors.New("refused")
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx)
	m.refusedAt.Store(time.Now().Add(-time.Hour).UnixNano())

	if err := m.RefreshUsers(); !errors.Is(err, context.Canceled) {
		t.Fatalf("RefreshUsers() error = %v, want context.Canceled", err)
	}

	if tests != 0 {
		t.Errorf("the login was tested %d times after cancel, want 0", tests)
	}
}
