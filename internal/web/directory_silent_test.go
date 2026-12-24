package web

import (
	"context"
	"net"
	"testing"
	"time"

	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// silentDirectory accepts connections and never answers.
func silentDirectory(t *testing.T) string {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	return "ldap://" + listener.Addr().String()
}

// The connection of a read ends with the read's deadline also when the
// directory accepts it and does not answer the sign-in, so that no goroutine
// and no connection outlasts the request.
func TestSilentDirectory_ConnectionEndsWithTheDeadline(t *testing.T) {
	const limit = 100 * time.Millisecond

	app := &App{ldapConfig: ldap.Config{Server: silentDirectory(t), BaseDN: "dc=test,dc=local"}}

	for name, read := range map[string]func(ctx context.Context) error{
		"directory browser": func(ctx context.Context) error {
			_, _, err := app.directoryReaderFor(ctx, secUserDN, "pw")

			return err
		},
		"account security": func(ctx context.Context) error {
			if vm := app.readAccountSecurity(ctx, "session", secUserDN, "pw", secUserDN).vm; vm.Note != "" {
				return context.DeadlineExceeded
			}

			return nil
		},
		"login restriction and unlock": func(context.Context) error {
			_, err := ldap.New(app.ldapConfig, secUserDN, "pw", connectWithin(limit))

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()

			ended := make(chan error, 1)
			go func() { ended <- read(ctx) }()

			select {
			case err := <-ended:
				assert.Error(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("the connection outlasts the deadline")
			}
		})
	}
}
