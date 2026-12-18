//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tableAlignmentScript measures the rendered text of a list table, not the
// cell boxes: for each column the offset between the header text and the cell
// text on the side the column is aligned to, and for each row the spread of
// the first text baselines. Empty cells have no text and are skipped.
const tableAlignmentScript = `() => {
	const textBox = (cell) => {
		const rects = [];
		const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
		for (let n = walker.nextNode(); n; n = walker.nextNode()) {
			const text = n.data.trim();
			if (!text) continue;
			const range = document.createRange();
			const start = n.data.indexOf(text);
			range.setStart(n, start);
			range.setEnd(n, start + text.length);
			rects.push(...range.getClientRects());
		}
		if (!rects.length) return null;
		return { left: Math.min(...rects.map(r => r.left)), right: Math.max(...rects.map(r => r.right)) };
	};
	const baseline = (cell) => {
		const probe = document.createElement('span');
		probe.style.cssText = 'display:inline-block;width:0;height:0';
		(cell.querySelector('a') || cell).prepend(probe);
		const y = probe.getBoundingClientRect().bottom;
		probe.remove();
		return y;
	};
	const table = document.querySelector('.list-table');
	const heads = [...table.querySelectorAll('thead th')], rows = [...table.querySelectorAll('tbody tr')];
	const columns = heads.map((th, i) => {
		const cells = rows.map(r => r.cells[i]);
		const boxes = cells.map(textBox).filter(Boolean);
		const align = getComputedStyle(cells[0]).textAlign;
		const head = textBox(th);
		return {
			name: th.textContent.trim().split(/\s/)[0],
			align: align,
			headAlign: getComputedStyle(th).textAlign,
			offset: align === 'right'
				? head.right - Math.max(...boxes.map(b => b.right))
				: head.left - Math.min(...boxes.map(b => b.left)),
		};
	});
	const spread = rows.map(r => {
		const ys = [...r.cells].filter(textBox).map(baseline);
		return Math.max(...ys) - Math.min(...ys);
	});
	const dn = table.querySelector('.list-table__dn');
	return {
		columns: columns,
		baselineSpread: Math.max(...spread),
		dnWidth: dn ? dn.getBoundingClientRect().width : null,
	};
}`

// TestListTables_ColumnsAlign checks the alignment rules the users, groups
// and computers tables share: text columns are left-aligned, the member count
// is right-aligned, each header sits exactly over its values, the values of a
// row start on one baseline even when a neighbouring cell wraps, and the DN
// column keeps a minimum width.
func TestListTables_ColumnsAlign(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	defer page.Close()

	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsAdmin())

	for _, tc := range []struct {
		name, path string
		align      []string
	}{
		{"users", "/users?view=table", []string{"left", "left", "left", "left"}},
		{"groups", "/groups?view=table", []string{"left", "right", "left"}},
		{"groups sorted by members", "/groups?view=table&sort=members&dir=desc", []string{"left", "right", "left"}},
		{"computers", "/computers?view=table", []string{"left", "left", "left", "left"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp.Navigate(tc.path)

			for _, width := range []int{1280, 375} {
				require.NoError(t, page.SetViewportSize(width, 900))

				raw, err := page.Evaluate(tableAlignmentScript)
				require.NoError(t, err)
				m, ok := raw.(map[string]any)
				require.True(t, ok, "unexpected measurement %v", raw)
				columns, ok := m["columns"].([]any)
				require.True(t, ok, "unexpected columns %v", m["columns"])
				require.Len(t, columns, len(tc.align))

				for i, c := range columns {
					col := c.(map[string]any)
					assert.Equal(t, tc.align[i], col["align"], "%d px: alignment of the %v values", width, col["name"])
					assert.Equal(t, tc.align[i], col["headAlign"], "%d px: alignment of the %v header", width, col["name"])
					assert.InDelta(t, 0, toFloat(col["offset"]), 0.5,
						"%d px: %v header must sit over its values", width, col["name"])
				}

				assert.InDelta(t, 0, toFloat(m["baselineSpread"]), 1,
					"%d px: values of a row must start on one baseline", width)
				if m["dnWidth"] != nil {
					// 4.5rem at the 16 px root size of this page. Without the
					// minimum the column shrinks to its two-letter header and
					// one DN fills more than a screen at 375 px.
					assert.GreaterOrEqual(t, toFloat(m["dnWidth"]), 71.5,
						"%d px: DN column must keep its minimum width", width)
				}
			}
		})
	}
}
