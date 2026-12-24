package templates

import (
	"fmt"
	"strings"
)

// memberSummary words the number of direct members of a group, the count that
// the group list, its sort, the export and the graph show as well. When not all
// of them are users, it names the kinds, because the page lists the users apart.
func memberSummary(vm GroupDrawerVM) string {
	total := len(vm.Group.Group.Members)
	users := len(vm.Group.Members)
	summary := fmt.Sprintf("%d members", total)

	if users == total {
		return summary
	}

	var kinds []string

	for _, kind := range []struct {
		count     int
		one, many string
	}{
		{users, "user", "users"},
		{vm.Computers, "computer", "computers"},
		{len(vm.ChildGroups), "group", "groups"},
		{total - users - vm.Computers - len(vm.ChildGroups), "other or not visible to you", "others or not visible to you"},
	} {
		switch {
		case kind.count == 1:
			kinds = append(kinds, "1 "+kind.one)
		case kind.count > 1:
			kinds = append(kinds, fmt.Sprintf("%d %s", kind.count, kind.many))
		}
	}

	return summary + ": " + strings.Join(kinds, ", ")
}
