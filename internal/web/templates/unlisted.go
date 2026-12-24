package templates

import (
	"fmt"
	"slices"
)

// dnEntry is an entry of a list on a detail page.
type dnEntry interface{ DN() string }

// unlistedID is the id of the mark in row i of the list that kind names.
func unlistedID(kind string, i int) string {
	return fmt.Sprintf("unlisted-%s-%d", kind, i)
}

// hasUnlisted reports whether one of entries is in unlisted.
func hasUnlisted[T dnEntry](entries []T, unlisted map[string]bool) bool {
	return slices.ContainsFunc(entries, func(e T) bool { return unlisted[e.DN()] })
}

// offersUnlisted reports whether an add form with choices offers every one of
// entries that is in unlisted. A group that would close a cycle is no choice.
func offersUnlisted[T dnEntry](entries []T, unlisted map[string]bool, choices []T) bool {
	offered := make(map[string]struct{}, len(choices))
	for _, choice := range choices {
		offered[choice.DN()] = struct{}{}
	}

	return !slices.ContainsFunc(entries, func(e T) bool {
		_, ok := offered[e.DN()]

		return unlisted[e.DN()] && !ok
	})
}
