package web

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entriesClient replays a fixed answer of a search.
type entriesClient struct {
	entries []*goldap.Entry
	err     error
	request *goldap.SearchRequest
	block   bool
}

func (c *entriesClient) SearchIter(ctx context.Context, req *goldap.SearchRequest) iter.Seq2[*goldap.Entry, error] {
	return func(yield func(*goldap.Entry, error) bool) {
		c.request = req

		if c.block {
			<-ctx.Done()
			yield(nil, ctx.Err())

			return
		}

		if c.err != nil {
			yield(nil, c.err)

			return
		}

		for _, entry := range c.entries {
			if !yield(entry, nil) {
				return
			}
		}
	}
}

func TestReadOwnEntry(t *testing.T) {
	const dn = "cn=alice,ou=people,dc=test,dc=local"

	entry := func(dn string) *goldap.Entry { return goldap.NewEntry(dn, map[string][]string{"cn": {"alice"}}) }

	t.Run("sends a bounded base search for the attributes asked", func(t *testing.T) {
		c := &entriesClient{entries: []*goldap.Entry{entry(dn)}}

		got, err := readOwnEntry(t.Context(), c, dn, []string{"cn", "pwdChangedTime"})

		require.NoError(t, err)
		assert.Equal(t, dn, got.DN)
		assert.Equal(t, dn, c.request.BaseDN)
		assert.Equal(t, goldap.ScopeBaseObject, c.request.Scope)
		assert.Equal(t, 1, c.request.SizeLimit)
		assert.Positive(t, c.request.TimeLimit)
		assert.Equal(t, []string{"cn", "pwdChangedTime"}, c.request.Attributes)
	})

	t.Run("a DN that differs only in case and spacing is the same entry", func(t *testing.T) {
		c := &entriesClient{entries: []*goldap.Entry{entry("CN=Alice, OU=People,DC=test,DC=local")}}

		_, err := readOwnEntry(t.Context(), c, dn, nil)

		require.NoError(t, err)
	})

	t.Run("another entry than the one asked for is refused", func(t *testing.T) {
		c := &entriesClient{entries: []*goldap.Entry{entry("cn=bob,ou=people,dc=test,dc=local")}}

		_, err := readOwnEntry(t.Context(), c, dn, nil)

		require.Error(t, err)
		assert.NotErrorIs(t, err, errEntryNotVisible)
	})

	t.Run("more than one entry is refused", func(t *testing.T) {
		c := &entriesClient{entries: []*goldap.Entry{entry(dn), entry(dn)}}

		_, err := readOwnEntry(t.Context(), c, dn, nil)

		require.Error(t, err)
	})

	t.Run("no entry and no such object both read as not visible", func(t *testing.T) {
		_, err := readOwnEntry(t.Context(), &entriesClient{}, dn, nil)
		require.ErrorIs(t, err, errEntryNotVisible)

		c := &entriesClient{err: goldap.NewError(goldap.LDAPResultNoSuchObject, errors.New("gone"))}
		_, err = readOwnEntry(t.Context(), c, dn, nil)
		require.ErrorIs(t, err, errEntryNotVisible)
	})

	t.Run("another error passes through and is not read as not visible", func(t *testing.T) {
		c := &entriesClient{err: errors.New("connection reset")}

		_, err := readOwnEntry(t.Context(), c, dn, nil)

		require.Error(t, err)
		assert.NotErrorIs(t, err, errEntryNotVisible)
	})

	t.Run("a malformed DN never reaches the directory", func(t *testing.T) {
		c := &entriesClient{}

		for _, bad := range []string{"", "cn=a\x00b,dc=x"} {
			_, err := readOwnEntry(t.Context(), c, bad, nil)
			require.Error(t, err, bad)
		}

		assert.Nil(t, c.request)
	})

	t.Run("the read ends with the context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := readOwnEntry(ctx, &entriesClient{block: true}, dn, nil)

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 2*time.Second)
	})
}

func TestDNUnderBase(t *testing.T) {
	assert.True(t, dnUnderBase("cn=a,ou=people,dc=test,dc=local", "dc=test,dc=local"))
	assert.True(t, dnUnderBase("CN=a,OU=People,DC=Test,DC=Local", "dc=test, dc=local"))
	assert.True(t, dnUnderBase("dc=test,dc=local", "dc=test,dc=local"), "the base itself")
	assert.False(t, dnUnderBase("cn=a,dc=other,dc=local", "dc=test,dc=local"))
	assert.False(t, dnUnderBase("cn=a,dc=test,dc=local", "ou=people,dc=test,dc=local"), "a parent of the base")
	assert.False(t, dnUnderBase("not a dn", "dc=test,dc=local"))
}
