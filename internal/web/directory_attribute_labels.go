package web

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// directoryAttributeLabelsMax bounds the attribute_labels map of the views
// file.
const directoryAttributeLabelsMax = 200

// checkAttributeLabels checks the attribute_labels map of the views file and
// returns it keyed by the lower-case attribute name. A label may name any
// attribute: it only changes the text shown for the name, never a value.
func checkAttributeLabels(labels map[string]string) (map[string]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}

	if len(labels) > directoryAttributeLabelsMax {
		why := fmt.Sprintf("lists %d labels, at most %d are allowed", len(labels), directoryAttributeLabelsMax)

		return nil, &directoryViewError{Entry: "the file", Field: "attribute_labels", Why: why}
	}

	out := make(map[string]string, len(labels))

	// The map has no order; sort the keys so the first error is the same on
	// every start.
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		entry := "attribute_labels " + strconv.Quote(name)

		if !directoryViewAttrPattern.MatchString(name) {
			return nil, &directoryViewError{Entry: entry, Field: "attribute", Why: "is not an attribute name"}
		}

		label := strings.TrimSpace(labels[name])
		if !validViewLabel(label, 1) {
			why := fmt.Sprintf("must be 1 to %d characters without control characters", directoryViewLabelMax)

			return nil, &directoryViewError{Entry: entry, Field: "label", Why: why}
		}

		key := strings.ToLower(name)
		if _, dup := out[key]; dup {
			return nil, &directoryViewError{Entry: entry, Field: "attribute", Why: "is listed twice, names differ only in case"}
		}

		out[key] = label
	}

	return out, nil
}
