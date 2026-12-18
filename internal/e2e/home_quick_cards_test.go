//go:build e2e

package e2e

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// quickCardsScript measures the dashboard cards: box of each card, the gap
// between the rows and the space below the last card, next to the values
// the grid container declares for them.
const quickCardsScript = `() => {
	const row = document.querySelector('.home__quickrow');
	const cards = [...row.children].map(c => {
		const r = c.getBoundingClientRect();
		return { top: r.top, bottom: r.bottom, height: r.height };
	});
	const css = getComputedStyle(row);
	const last = Math.max(...cards.map(c => c.bottom));
	return {
		cards: cards,
		rowGap: parseFloat(css.rowGap),
		marginBelow: parseFloat(css.marginBottom),
		spaceBelow: document.querySelector('.home__blocks').getBoundingClientRect().top - last,
	};
}`

// TestHome_QuickCardsShareHeightAndSpacing checks that "My profile" and the
// server info card have the same height side by side, and that the grid alone
// sets the space around them, also when they stack. The info card is a
// <section>, and Pico gives every section a bottom margin: inside the grid
// that margin made the card shorter than its neighbour and added to the space
// below it.
func TestHome_QuickCardsShareHeightAndSpacing(t *testing.T) {
	cfg := DefaultTestConfig()
	tb := NewTestBrowser(t, cfg)
	defer tb.Close()

	page := tb.NewPage(t)
	defer page.Close()

	tp := NewTestPage(t, page, cfg)
	require.NoError(t, tp.LoginAsTestUser())
	tp.Navigate("/")

	for _, tc := range []struct {
		name  string
		width int
		// stacked is true below the 640 px breakpoint of .home__quickrow.
		stacked bool
	}{
		{"side by side", 1280, false},
		{"stacked", 375, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, page.SetViewportSize(tc.width, 900))

			raw, err := page.Evaluate(quickCardsScript)
			require.NoError(t, err)
			m, ok := raw.(map[string]any)
			require.True(t, ok, "unexpected measurement %v", raw)
			cards, ok := m["cards"].([]any)
			require.True(t, ok, "unexpected cards %v", m["cards"])
			require.Len(t, cards, 2, "a regular user sees the profile and the server info card")

			profile, info := cards[0].(map[string]any), cards[1].(map[string]any)
			if tc.stacked {
				assert.InDelta(t, toFloat(m["rowGap"]), toFloat(info["top"])-toFloat(profile["bottom"]), 0.5,
					"space between the stacked cards must be the grid gap")
			} else {
				assert.InDelta(t, toFloat(profile["top"]), toFloat(info["top"]), 0.5, "cards must start on one line")
				assert.InDelta(t, toFloat(profile["height"]), toFloat(info["height"]), 0.5, "cards must have the same height")
			}
			assert.InDelta(t, toFloat(m["marginBelow"]), toFloat(m["spaceBelow"]), 0.5,
				"space below the cards must be the margin of the card row")
		})
	}
}
