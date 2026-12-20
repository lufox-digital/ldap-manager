package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var dirValueBlock = regexp.MustCompile(`(?s)<div class="dir-value">(.*?)</div>`)

// The entry view offers a copy button for the DN and for each text value, with
// a label that names the value; a hidden or binary value has no button, so
// nothing the view withholds can be copied from it.
func TestDirectory_EntryOffersCopyButtonsForTextOnly(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=alice," + dirOU
	entry := dirEntry(dn, map[string][]string{
		"objectClass":  {"inetOrgPerson"},
		"mail":         {"alice@example.com", "a@example.com"},
		"description":  {"<script>alert(1)</script>"},
		"userPassword": {"{SSHA}Zx-hash"},
	})
	entry.Attributes = append(entry.Attributes, &goldap.EntryAttribute{Name: "jpegPhoto", Values: []string{"\xff\xd8"}, ByteValues: [][]byte{{0xff, 0xd8, 0x00, 0x01}}})
	f.entries[strings.ToLower(dn)] = entry
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)

	has(t, body, `<code>`+dn+`</code>`)
	has(t, body, `data-copy-value="&#34;`+dn+`&#34;"`)
	has(t, body, `data-copy-what="the DN"`)
	has(t, body, `aria-label="Copy the DN"`)
	has(t, body, `aria-label="Copy value 1 of mail"`)
	has(t, body, `aria-label="Copy value 2 of mail"`)
	has(t, body, `aria-label="Copy value of description"`)
	has(t, body, `<span class="dir-value__text">&lt;script&gt;alert(1)&lt;/script&gt;</span>`)
	has(t, body, `data-copy-value="&#34;\u003cscript\u003ealert(1)\u003c/script\u003e&#34;"`)
	assert.Equal(t, 4, strings.Count(body, "data-copy-what="), "the DN and the three text values, no more")
	assert.Equal(t, 4, strings.Count(body, `class="dir-copy" hidden data-copy `), "each button is rendered hidden: a browser with an older script or stylesheet shows none")

	var hiddenBlocks, binaryBlocks int

	for _, m := range dirValueBlock.FindAllStringSubmatch(body, -1) {
		switch {
		case strings.Contains(m[1], "hidden: sensitive attribute"):
			hiddenBlocks++

			lacks(t, m[1], "data-copy")
			lacks(t, m[1], "Zx-hash")
		case strings.Contains(m[1], "binary, 4 bytes"):
			binaryBlocks++

			lacks(t, m[1], "data-copy")
		default:
			has(t, m[1], "data-copy-value")
			has(t, m[1], "data-copy")
		}
	}

	assert.Equal(t, 1, hiddenBlocks)
	assert.Equal(t, 1, binaryBlocks)
	lacks(t, body, "Zx-hash")
}

// The copy buttons stay out of view until the script marks the page, so a
// browser that cannot write to the clipboard shows none.
func TestDirectory_CopyButtonsAreHiddenUntilTheScriptEnablesThem(t *testing.T) {
	css, err := copyStatic("app.css")
	require.NoError(t, err)

	assert.Regexp(t, `(?s)\.dir-copy \{[^}]*display: none`, css)
	assert.Contains(t, css, "[data-copy-ready] .dir-copy")

	js, err := copyStatic("js/v2-directory.js")
	require.NoError(t, err)

	assert.Contains(t, js, `navigator.clipboard && window.isSecureContext`)
	assert.Contains(t, js, `"data-copy-ready"`)
	assert.Contains(t, js, `removeAttribute("hidden")`, "the script shows the buttons the server rendered hidden")
	assert.Contains(t, js, "new MutationObserver(revealCopy)", "also in a panel loaded later")
}

func copyStatic(name string) (string, error) {
	raw, err := os.ReadFile(filepath.Join("static", filepath.FromSlash(name)))

	return string(raw), err
}

// The copied text is a JSON string in an attribute: a carriage return in a value
// survives parsing there, where text content would turn it into a line feed.
func TestDirectory_CopyValueKeepsCarriageReturns(t *testing.T) {
	f := newFakeDirectory()
	dn := "cn=alice," + dirOU
	f.entries[strings.ToLower(dn)] = dirEntry(dn, map[string][]string{
		"objectClass": {"inetOrgPerson"},
		"description": {"Line 1\r\nLine 2\tTab \"q\""},
	})
	app, cookies := directoryApp(t, f)

	status, body := dirGet(t, app, cookies, "/directory/entry", url.Values{"dn": {dn}})
	require.Equal(t, http.StatusOK, status)

	has(t, body, `data-copy-value="&#34;Line 1\r\nLine 2\tTab \&#34;q\&#34;&#34;"`)
}
