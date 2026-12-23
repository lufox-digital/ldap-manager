//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/mxschmitt/playwright-go"
	ldap "github.com/netresearch/simple-ldap-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netresearch/ldap-manager/internal/options"
	"github.com/netresearch/ldap-manager/internal/web"
)

const (
	guestPeople       = 60
	guestLongName     = "Maximiliane-Alexandra Freifrau von Hohenstein-Wittgenbach zu Oberlauterbach"
	guestLongDept     = "Zentralabteilung Informationssicherheit, Datenschutzgrundverordnung und Rechenzentrumsbetrieb"
	guestUnbrokenDept = "Donaudampfschifffahrtselektrizitätenhauptbetriebswerkbauunterbeamtengesellschaft"
	guestPlainName    = "Zoe Ohne-Abteilung"
)

// guestPerson returns the attributes of the invented person i. The first three
// are the hard cases: long texts, a word that cannot wrap, and no department.
func guestPerson(i int) (name, dept string, phones []string) {
	switch i {
	case 0:
		return guestLongName, guestLongDept,
			[]string{"+49 30 5550100-1001", "+49 30 5550100-1002", "+49 151 55501001", "+49 30 5550100-9 (fax)"}
	case 1:
		return "Bartholomäus Müller-Lüdenscheidt", guestUnbrokenDept, []string{"+49 30 5550100-1101"}
	case 2:
		return guestPlainName, "", []string{"+49 30 5550100-1201", "+49 151 55501201"}
	}

	first := []string{"Anna", "Jonas", "Katharina", "Friedrich", "Marie-Luise", "Ömer", "Charlotte", "Sören"}
	last := []string{"Schmidt", "Weber-Hoffmann", "Krüger", "von der Heide", "Papadopoulos", "Lindström", "Baumgartner"}
	depts := []string{"Sales", "Human Resources", "Research and Development", "Facility Management", "Finance and Controlling"}

	name = fmt.Sprintf("%s %s", first[i%len(first)], last[i%len(last)])

	return name, depts[i%len(depts)], []string{fmt.Sprintf("+49 30 5550100-%d", 1300+i)}
}

// guestMail builds the address of a person from the name.
func guestMail(name string) string {
	local := strings.NewReplacer(" ", ".", "ä", "ae", "ö", "oe", "ü", "ue", "Ö", "oe").Replace(name)

	return strings.ToLower(local) + "@staff.example.com"
}

// startGuestPeopleApp starts a directory and an application of its own with
// invented people, so the other tests do not see them.
func startGuestPeopleApp(t *testing.T) TestConfig {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	container, uri, err := startOpenLDAP(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })

	acl := strings.ReplaceAll(aclLDIF, "ou=printers,", "ou=staff,")
	require.NoError(t, execLDAP(ctx, container, "ldapmodify", "-x", "-D", bootstrapConfigDN, "-w", bootstrapAdminPass,
		"-H", "ldap://localhost", acl))

	l, err := goldap.DialURL(uri)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	require.NoError(t, l.Bind(bootstrapAdminDN, bootstrapAdminPass))

	base := "ou=staff," + bootstrapBaseDN
	ou := goldap.NewAddRequest(base, nil)
	ou.Attribute("objectClass", []string{"organizationalUnit"})
	ou.Attribute("ou", []string{"staff"})
	require.NoError(t, l.Add(ou))

	for i := range guestPeople {
		name, dept, phones := guestPerson(i)
		add := goldap.NewAddRequest(fmt.Sprintf("uid=p%02d,%s", i, base), nil)
		add.Attribute("objectClass", []string{"inetOrgPerson"})
		add.Attribute("cn", []string{name})
		add.Attribute("sn", []string{name})
		add.Attribute("telephoneNumber", phones)
		add.Attribute("mail", []string{guestMail(name)})

		if dept != "" {
			add.Attribute("departmentNumber", []string{dept})
		}

		require.NoError(t, l.Add(add))
	}

	labels := filepath.Join(t.TempDir(), "views.yaml")
	require.NoError(t, os.WriteFile(labels, []byte("attribute_labels:\n  cn: Name\n  departmentNumber: Department\n"+
		"  telephoneNumber: Phone\n  mail: Email\n"), 0o600))

	app, err := web.NewApp(&options.Opts{
		LDAP:               ldap.Config{Server: uri, BaseDN: bootstrapBaseDN},
		DirectoryViewsFile: labels,
		PinnedPath:         "none",
		SessionDuration:    time.Hour,
		Anonymous: options.AnonymousBrowsing{
			Enabled: true, BaseDN: base, Attributes: []string{"cn", "departmentNumber", "telephoneNumber", "mail"},
		},
	})
	require.NoError(t, err)

	port, err := freePort()
	require.NoError(t, err)

	appCtx, stop := context.WithCancel(context.Background())
	go func() { _ = app.Listen(appCtx, fmt.Sprintf("127.0.0.1:%d", port)) }()
	t.Cleanup(func() {
		_ = app.Shutdown(context.Background())
		stop()
	})

	config := DefaultTestConfig()
	config.BaseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	require.NoError(t, waitForReady(ctx, config.BaseURL))

	return config
}

// pageWidths returns the scrollWidth and the clientWidth of the page.
func pageWidths(t *testing.T, page playwright.Page) (scroll, client int) {
	t.Helper()

	got, err := page.Evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
	require.NoError(t, err)

	pair, ok := got.([]any)
	require.True(t, ok)

	return intOf(pair[0]), intOf(pair[1])
}

// The list and the entry pages hold real-life lengths: long names, words that
// cannot wrap, several numbers, and an attribute that a person lacks.
func TestGuestBrowsing_People(t *testing.T) {
	config := startGuestPeopleApp(t)
	browser := NewTestBrowser(t, config)
	defer browser.Close()

	page := browser.NewPage(t)
	defer page.Close()
	tp := NewTestPage(t, page, config)

	tp.Navigate("/guest")
	rows, err := page.Locator(".guest-list tbody tr").Count()
	require.NoError(t, err)
	require.Equal(t, guestPeople, rows)

	entry := func(name string) string {
		tp.Navigate("/guest")
		href, err := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: name}).GetAttribute("href")
		require.NoError(t, err)

		return href
	}

	pages := []struct{ name, path string }{
		{"list", "/guest"},
		{"search", "/guest?q=krüger"},
		{"no match for a long word", "/guest?q=" + strings.Repeat("abcdefghij", 12)},
		{"entry-long", entry(guestLongName)},
		{"entry-unbroken", entry("Bartholomäus Müller-Lüdenscheidt")},
		{"entry-without-department", entry(guestPlainName)},
	}

	for _, width := range []int{320, 768, 1280} {
		require.NoError(t, page.SetViewportSize(width, 800))

		for _, p := range pages {
			tp.Navigate(p.path)

			scroll, client := pageWidths(t, page)
			t.Logf("%s at %d px: scrollWidth %d, clientWidth %d", p.name, width, scroll, client)
			assert.LessOrEqual(t, scroll, client, "%s at %d px", p.name, width)

			clipped, err := page.Evaluate(`() => [...document.querySelectorAll('main th, main td, main h1, main p')]
				.filter(e => !e.closest('.sr-only') && e.scrollWidth > e.clientWidth + 1)
				.map(e => e.textContent.trim().slice(0, 40))`)
			require.NoError(t, err)
			assert.Empty(t, clipped, "text wider than its box: %s at %d px", p.name, width)

			if strings.HasPrefix(p.name, "entry") {
				share, err := page.Evaluate(`() => 100 * document.querySelector('main td').clientWidth
					/ document.querySelector('main table').clientWidth`)
				require.NoError(t, err)
				assert.Greater(t, toFloat(share), 55.0, "share of the values in the width: %s at %d px", p.name, width)
			}

			if !strings.Contains(p.name, " ") {
				guestShot(t, page, fmt.Sprintf("people-%s-%d", p.name, width))
			}
		}
	}

	require.NoError(t, page.SetViewportSize(320, 800))
	tp.Navigate("/guest")
	requireNoAxeViolations(t, page, "/guest with 60 people at 320 px")

	_, err = page.Evaluate("() => localStorage.setItem('theme', 'dark')")
	require.NoError(t, err)
	tp.Navigate("/guest")
	guestShot(t, page, "people-list-320-dark")
	requireNoAxeViolations(t, page, "/guest with 60 people in the dark theme")

	_, err = page.Evaluate("() => localStorage.removeItem('theme')")
	require.NoError(t, err)
	require.NoError(t, page.SetViewportSize(1280, 800))
	tp.Navigate("/guest?q=krüger")
	tabTo(t, page, `a[href^="/guest/entry/"]`)
	guestShot(t, page, "people-search-focus-1280")

	// The search field is one shape, and the summary starts where the table does.
	shape, err := page.Evaluate(`() => {
		const s = getComputedStyle(document.querySelector('#guest-q'));
		const left = q => document.querySelector(q).getBoundingClientRect().left;
		return [s.borderTopLeftRadius === s.borderTopRightRadius && s.borderBottomLeftRadius === s.borderBottomRightRadius,
			(() => { const r = document.createRange(); r.selectNodeContents(document.querySelector('main [role=status]'));
				return Math.abs(r.getBoundingClientRect().left - left('.guest-list')) < 1; })()];
	}`)
	require.NoError(t, err)
	assert.Equal(t, []any{true, true}, shape, "same corners on both sides, summary aligned with the table")
}
