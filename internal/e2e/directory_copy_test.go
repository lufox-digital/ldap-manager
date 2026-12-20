//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func copyPage(t *testing.T) (playwright.Page, func(string), func() string) {
	t.Helper()

	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	t.Cleanup(tb.Close)

	page := tb.NewPage(t)
	require.NoError(t, page.Context().GrantPermissions([]string{"clipboard-read", "clipboard-write"}))

	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	require.NoError(t, page.SetViewportSize(1280, 900))
	tp.Navigate("/directory?dn=" + dirE2EPrinter)

	statusHas := func(text string) {
		t.Helper()

		_, err := page.WaitForFunction("(text) => document.querySelector('[data-directory-status]').textContent.includes(text)", text)
		require.NoError(t, err, "the status line says %q", text)
	}
	clipboard := func() string {
		t.Helper()

		raw, err := page.Evaluate("() => navigator.clipboard.readText()")
		require.NoError(t, err)

		text, ok := raw.(string)
		require.True(t, ok)

		return text
	}

	return page, statusHas, clipboard
}

// TestDirectory_CopyButtonsCopyTheDNAndValues copies the DN with the mouse and a
// value with the keyboard: the clipboard holds the exact text, the button says
// "Copied" and the status line names what was copied.
func TestDirectory_CopyButtonsCopyTheDNAndValues(t *testing.T) {
	page, statusHas, clipboard := copyPage(t)

	dn := page.Locator("[aria-label='Copy the DN']")
	require.NoError(t, dn.WaitFor())
	require.NoError(t, dn.Click())
	statusHas("Copied the DN.")
	assert.Equal(t, dirE2EPrinter, clipboard())

	_, err := page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='the DN']\"); return b.textContent === 'Copied' && b.getAttribute('aria-label') === 'Copied the DN'; }", nil)
	require.NoError(t, err, "the button shows the copied state")

	_, err = page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='the DN']\"); return b.textContent === 'Copy' && b.getAttribute('aria-label') === 'Copy the DN'; }", nil)
	require.NoError(t, err, "the button returns to Copy")

	description := page.Locator("[aria-label='Copy value of description']")
	require.NoError(t, description.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	statusHas("Copied value of description.")
	assert.Equal(t, "Laser printer, first floor", clipboard())

	requireNoAxeViolations(t, page, "/directory (copy buttons)")
}

// TestDirectory_CopyFailureIsVisible shows a refused write on the button itself,
// replaces a "Copied" state that is still on, and is announced like a success.
func TestDirectory_CopyFailureIsVisible(t *testing.T) {
	page, statusHas, _ := copyPage(t)

	// The aria-label changes with the state, so the button is found by its
	// stable data attribute.
	description := page.Locator("[data-copy-what='value of description']")
	require.NoError(t, description.WaitFor())

	_, err := page.Evaluate("() => { window.__firstCopy = performance.now(); }")
	require.NoError(t, err)
	require.NoError(t, description.Click())
	statusHas("Copied value of description.")

	// A refusal while the "Copied" state is still on.
	_, err = page.Evaluate("() => { navigator.clipboard.writeText = () => Promise.reject(new Error('denied')); }")
	require.NoError(t, err)
	require.NoError(t, description.Click())

	_, err = page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='value of description']\"); return b.textContent === 'Copy failed: copy by hand' && !b.hasAttribute('data-copied') && b.hasAttribute('data-failed') && b.getAttribute('aria-label').startsWith(b.textContent); }", nil)
	require.NoError(t, err, "the button shows the failure, not Copied")
	statusHas("Could not copy value of description.")

	// The success timer of the first click would fire 2 s after it. The
	// failure stays past that moment and goes back only on its own timer.
	_, err = page.WaitForFunction("() => performance.now() - window.__firstCopy > 2400", nil)
	require.NoError(t, err)

	failed, err := page.Evaluate("() => { const b = document.querySelector(\"[data-copy-what='value of description']\"); return b.textContent === 'Copy failed: copy by hand' && b.hasAttribute('data-failed'); }")
	require.NoError(t, err)
	assert.Equal(t, true, failed, "the earlier success timer does not reset the failed button")

	_, err = page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='value of description']\"); return b.textContent === 'Copy' && !b.hasAttribute('data-failed'); }", nil)
	require.NoError(t, err, "the failure goes back by itself")

	requireNoAxeViolations(t, page, "/directory (copy failed)")
}

// TestDirectory_CopyResultIsNotAnnouncedOverANewerStatus writes the status
// line while the clipboard write is still pending: the late result updates the
// button only, and the newer message stays.
func TestDirectory_CopyResultIsNotAnnouncedOverANewerStatus(t *testing.T) {
	page, _, _ := copyPage(t)

	require.NoError(t, page.Locator("[data-copy-what='the DN']").WaitFor())

	for _, outcome := range []string{"resolve", "reject"} {
		got, err := page.Evaluate(`async (outcome) => {
			let settle;
			navigator.clipboard.writeText = () => new Promise((resolve, reject) => {
				settle = outcome === 'resolve' ? resolve : () => reject(new Error('denied'));
			});
			const button = document.querySelector("[data-copy-what='the DN']");
			button.click();
			const f = document.querySelector('[data-directory-search]');
			f.querySelector('[name=q]').value = 'a';
			f.dispatchEvent(new Event('submit', {cancelable: true}));
			settle();
			await new Promise((resolve) => setTimeout(resolve, 300));
			return [document.querySelector('[data-directory-status]').textContent, button.hasAttribute('data-copied'), button.hasAttribute('data-failed')];
		}`, outcome)
		require.NoError(t, err, outcome)

		parts, ok := got.([]any)
		require.True(t, ok, outcome)
		require.Len(t, parts, 3, outcome)
		assert.Equal(t, "Enter 2 to 64 characters to search.", parts[0], "%s: the newer status stays", outcome)
		assert.Equal(t, outcome == "resolve", parts[1], "%s: the button shows the result", outcome)
		assert.Equal(t, outcome == "reject", parts[2], "%s: the button shows the result", outcome)

		_, err = page.WaitForFunction("() => { const b = document.querySelector(\"[data-copy-what='the DN']\"); return b.textContent === 'Copy'; }", nil)
		require.NoError(t, err, outcome)
	}
}

// TestDirectory_RepeatedCopyIsAnnouncedAgain clears the status line before it
// sets the same message, so a screen reader hears each copy.
func TestDirectory_RepeatedCopyIsAnnouncedAgain(t *testing.T) {
	page, statusHas, _ := copyPage(t)

	dn := page.Locator("[aria-label='Copy the DN']")
	require.NoError(t, dn.WaitFor())

	_, err := page.Evaluate("() => { window.__said = []; new MutationObserver(() => window.__said.push(document.querySelector('[data-directory-status]').textContent)).observe(document.querySelector('[data-directory-status]'), {childList: true, characterData: true, subtree: true}); }")
	require.NoError(t, err)

	require.NoError(t, dn.Click())
	statusHas("Copied the DN.")
	require.NoError(t, dn.Click())

	_, err = page.WaitForFunction("() => { const s = window.__said; const first = s.indexOf('Copied the DN.'); return first >= 0 && s.indexOf('', first) > first && s.indexOf('Copied the DN.', s.indexOf('', first)) > 0; }", nil)
	require.NoError(t, err, "the message is set a second time after the line was cleared")
}

// TestDirectory_CopyKeepsCarriageReturns copies a value with a CRLF from the
// fragment the server renders: the clipboard gets CRLF, not LF.
func TestDirectory_CopyKeepsCarriageReturns(t *testing.T) {
	page, statusHas, clipboard := copyPage(t)

	// The attribute value is what the template writes for "Line 1\r\nLine 2".
	fragment := `<div class="dir-entry" data-dir-dn="x"><p class="dir-entry__dn"><code>x</code></p>` +
		`<table><tbody><tr><th scope="row">description</th><td><div class="dir-value"><span class="dir-value__text">Line 1
Line 2</span>` +
		`<button type="button" class="dir-copy" data-copy data-copy-what="value of description" data-copy-value="&#34;Line 1\r\nLine 2&#34;" aria-label="Copy value of description">Copy</button></div></td></tr></tbody></table></div>`

	require.NoError(t, page.Route("**/directory/entry?*", func(route playwright.Route) {
		_ = route.Fulfill(playwright.RouteFulfillOptions{ContentType: playwright.String("text/html"), Body: fragment})
	}))

	root := treeItem(page, bootstrapBaseDN)
	require.NoError(t, root.WaitFor())
	require.NoError(t, root.Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))

	// Only the routed entry's button: a panel opened earlier may hold a button
	// with the same text, which would copy another value.
	button := page.Locator(".dir-entry[data-dir-dn='x'] [data-copy-what='value of description']")
	require.NoError(t, button.WaitFor())
	require.NoError(t, button.Click())
	statusHas("Copied value of description.")
	assert.Equal(t, "Line 1\r\nLine 2", clipboard())
}

// TestDirectory_PendingCopyAnnouncementDoesNotOverwriteANewerStatus arms the
// copy announcement and writes the status line again before it fires, from the
// search form and from selecting an entry: the newer message stays.
func TestDirectory_PendingCopyAnnouncementDoesNotOverwriteANewerStatus(t *testing.T) {
	page, _, _ := copyPage(t)

	dn := page.Locator("[aria-label='Copy the DN']")
	require.NoError(t, dn.WaitFor())
	require.NoError(t, page.Locator("[data-directory-saved-form=save]").WaitFor())

	for _, name := range []string{"nothing", "search", "save", "select"} {
		// The write resolves at once, so the announcement is armed when the
		// click handler's promise settles; the status line is written next.
		got, err := page.Evaluate(`async (name) => {
			navigator.clipboard.writeText = () => Promise.resolve();
			let answer = null;
			if (name === 'select') {
				// The entry answer arrives while the announcement is pending.
				const realFetch = window.fetch;
				window.fetch = (url, init) => new Promise((resolve) => {
					answer = () => { window.fetch = realFetch; resolve(new Response('<p>entry</p>', {status: 200})); };
				});
				document.querySelector('[role=treeitem] > .dir-node__row .dir-node__label, [role=treeitem] > .dir-node__row').click();
			}
			document.querySelector("[data-copy-what='the DN']").click();
			await new Promise((resolve) => setTimeout(resolve, 5));
			if (name === 'search') {
				const f = document.querySelector('[data-directory-search]');
				f.querySelector('[name=q]').value = 'a';
				f.dispatchEvent(new Event('submit', {cancelable: true}));
			} else if (name === 'save') {
				const f = document.querySelector('[data-directory-saved-form=save]');
				f.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true}));
			} else if (name === 'select') {
				answer();
			}
			await new Promise((resolve) => setTimeout(resolve, 300));
			return document.querySelector('[data-directory-status]').textContent;
		}`, name)
		require.NoError(t, err, name)

		text, ok := got.(string)
		require.True(t, ok, name)

		if name == "nothing" {
			assert.Equal(t, "Copied the DN.", text, "without another write the announcement is made")

			continue
		}

		assert.NotContains(t, text, "Copied", "%s: the newer status stays", name)
		assert.NotEmpty(t, text, name)

		if name == "select" {
			assert.Contains(t, text, "Showing the attributes of")
		}
	}
}
