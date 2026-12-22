package options

import (
	"fmt"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// Flag names of the login restriction; validation errors carry them as their
// field.
const (
	allowedUsersFlag  = "allowed-users"
	allowedGroupsFlag = "allowed-groups"
)

// parseAllowedUsers splits a comma-separated list of usernames. An unset
// (empty) value means no restriction by username. A value that is set but
// names nobody, such as " , ", is refused: read as "no restriction" it would
// open the login to everyone.
func parseAllowedUsers(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}

	if err := refuseQuotes(allowedUsersFlag, raw); err != nil {
		return nil, err
	}

	var users []string

	for entry := range strings.SplitSeq(raw, ",") {
		user := strings.TrimSpace(entry)
		if user == "" {
			continue
		}

		if err := refuseQuotes(allowedUsersFlag, user); err != nil {
			return nil, err
		}

		if strings.Contains(user, "=") {
			return nil, ValidationError{
				Field:   allowedUsersFlag,
				Message: fmt.Sprintf("%q is part of a DN; list usernames here and group DNs in --%s", user, allowedGroupsFlag),
			}
		}

		// A semicolon points to a wrong separator.
		if strings.Contains(user, ";") {
			return nil, ValidationError{
				Field:   allowedUsersFlag,
				Message: fmt.Sprintf("%q contains a semicolon; separate usernames with commas", user),
			}
		}

		users = append(users, user)
	}

	if len(users) == 0 {
		return nil, ValidationError{
			Field:   allowedUsersFlag,
			Message: "the value is set but names no user; name at least one, or leave it empty for no restriction",
		}
	}

	return users, nil
}

// parseAllowedGroups splits a semicolon-separated list of group DNs. A DN
// contains commas, so a comma cannot separate two of them; RFC 4514 requires a
// semicolon inside a DN to be escaped, so an unescaped one can. An escaped
// semicolon stays part of its DN. As in parseAllowedUsers, a value that is set
// but names no group is refused.
func parseAllowedGroups(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}

	if err := refuseQuotes(allowedGroupsFlag, raw); err != nil {
		return nil, err
	}

	var groups []string

	for _, entry := range splitUnescaped(raw, ';') {
		group := strings.TrimSpace(entry)
		if group == "" {
			continue
		}

		if err := refuseQuotes(allowedGroupsFlag, group); err != nil {
			return nil, err
		}

		if _, err := goldap.ParseDN(group); err != nil {
			return nil, ValidationError{
				Field:   allowedGroupsFlag,
				Message: fmt.Sprintf("%q is not a DN: %v", group, err),
			}
		}

		groups = append(groups, group)
	}

	if len(groups) == 0 {
		return nil, ValidationError{
			Field:   allowedGroupsFlag,
			Message: "the value is set but names no group; name at least one DN, or leave it empty for no restriction",
		}
	}

	return groups, nil
}

// refuseQuotes refuses a value or an entry that starts with a quoted part. A
// shell and a .env file remove the quotes, docker run --env-file does not, and
// the quoted name would then match nobody. A single apostrophe can belong to a
// username, so there one without a counterpart is accepted.
func refuseQuotes(field, value string) error {
	value = strings.TrimSpace(value)

	quoted := strings.HasPrefix(value, "\"") || strings.HasPrefix(value, "'") &&
		(field == allowedGroupsFlag || strings.Count(value, "'") > 1)
	if !quoted {
		return nil
	}

	return ValidationError{
		Field:   field,
		Message: fmt.Sprintf("%s starts with a quote; docker run --env-file keeps quotes, so leave them out there", value),
	}
}

// splitUnescaped splits s at every sep that no backslash escapes. The parts
// keep their escapes.
func splitUnescaped(s string, sep byte) []string {
	var parts []string

	start := 0

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}

	return append(parts, s[start:])
}
