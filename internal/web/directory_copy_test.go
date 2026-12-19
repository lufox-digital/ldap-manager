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

	has(t, body, `<span data-copy-text><code>`+dn+`</code></span>`)
	has(t, body, `data-copy-what="the DN" aria-label="Copy the DN"`)
	has(t, body, `aria-label="Copy value 1 of mail"`)
	has(t, body, `aria-label="Copy value 2 of mail"`)
	has(t, body, `aria-label="Copy value of description"`)
	has(t, body, `<span class="dir-value__text" data-copy-text>&lt;script&gt;alert(1)&lt;/script&gt;</span>`)
	assert.Equal(t, 4, strings.Count(body, "data-copy-what="), "the DN and the three text values, no more")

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
			has(t, m[1], "data-copy-text")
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
}

func copyStatic(name string) (string, error) {
	raw, err := os.ReadFile(filepath.Join("static", filepath.FromSlash(name)))

	return string(raw), err
}
