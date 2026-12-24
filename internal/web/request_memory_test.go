package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/ldap_cache"
	"github.com/netresearch/ldap-manager/internal/ldap_cache/cachetest"
	"github.com/netresearch/ldap-manager/internal/options"
)

// The caches outlive the request that changed a membership, so they keep their
// own copy of the DNs it named: in the bound forms of the user and the group
// page as well as in the single fields of the bulk actions.
func TestDirectoryChange_KeepsItsOwnCopyOfTheDNs(t *testing.T) {
	const (
		alice = "cn=alice,ou=people,dc=x"
		carol = "cn=carol,ou=people,dc=x"
		staff = "cn=staff,ou=groups,dc=x"
		admin = "cn=admin,ou=groups,dc=x"
	)

	// Each reads a member and a group from the request as the handlers do.
	sources := map[string]func(c fiber.Ctx) (member, group string){
		"group page form": func(c fiber.Ctx) (string, string) {
			var form groupModifyForm
			if err := c.Bind().Body(&form); err != nil || form.AddUser == nil || form.AddParent == nil {
				return "", ""
			}

			return *form.AddUser, *form.AddParent
		},
		"user page form": func(c fiber.Ctx) (string, string) {
			var form userModifyForm
			if err := c.Bind().Body(&form); err != nil || form.AddGroup == nil {
				return "", ""
			}

			return c.FormValue("adduser"), *form.AddGroup
		},
		"bulk fields": func(c fiber.Ctx) (string, string) {
			return c.FormValue("user_dn"), c.FormValue("group_dn")
		},
	}

	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			cache := ldap_cache.New(nil)
			cachetest.Seed(cache,
				[]ldap.User{cachetest.NewUserWithDN(alice, "alice", "alice", true, nil)},
				[]ldap.Group{cachetest.NewGroupWithDN(staff, "staff", nil)}, nil)

			f := createFiberApp(&options.Opts{})
			f.Post("/change", func(c fiber.Ctx) error {
				member, group := source(c)
				if member == "" || group == "" {
					return c.SendStatus(fiber.StatusBadRequest)
				}

				cache.OnAddUserToGroup(member, group)

				return c.SendStatus(fiber.StatusOK)
			})

			change := func(member, group string) *http.Request {
				form := url.Values{
					"adduser": {member}, "addparent": {group}, "addgroup": {group}, "user_dn": {member}, "group_dn": {group},
				}

				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/change", strings.NewReader(form.Encode()))
				require.NoError(t, err)
				req.Header.Set("Content-Type", fiber.MIMEApplicationForm)

				return req
			}
			overOneConnection(t, f, change(alice, staff), change(carol, admin))

			group, found := cache.Groups.FindByDN(staff)
			require.True(t, found)
			assert.Equal(t, []string{alice}, group.Members)

			user, err := cache.FindUserByDN(alice)
			require.NoError(t, err)
			assert.Equal(t, []string{staff}, user.Groups)
		})
	}
}
