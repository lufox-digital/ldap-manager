package options

import (
	"flag"
	"fmt"
	"regexp"
	"slices"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// Flag names of anonymous browsing; validation errors carry them as their field.
const (
	anonymousBrowsingFlag         = "anonymous-browsing"
	anonymousBaseDNFlag           = "anonymous-base-dn"
	anonymousAttributesFlag       = "anonymous-attributes"
	anonymousWithRestrictionsFlag = "anonymous-with-login-restriction"
)

// AnonymousBrowsing configures the pages that need no sign-in. Enabled false
// means that they do not exist.
type AnonymousBrowsing struct {
	Enabled bool
	// BaseDN is the entry below which visitors may see entries.
	BaseDN string
	// Attributes are the names of the attributes visitors may see, in the order
	// of the columns.
	Attributes []string
}

// anonymousFlags are the flags of anonymous browsing, set once flag.Parse ran.
type anonymousFlags struct {
	enabled, withRestriction *bool
	baseDN, attributes       *string
}

// registerAnonymousFlags registers the flags with their environment variables
// as defaults.
func registerAnonymousFlags() (*anonymousFlags, error) {
	enabled, err := envBoolOrDefault("LDAP_ANONYMOUS_BROWSING", false)
	if err != nil {
		return nil, err
	}

	withRestriction, err := envBoolOrDefault("LDAP_ANONYMOUS_WITH_LOGIN_RESTRICTION", false)
	if err != nil {
		return nil, err
	}

	return &anonymousFlags{
		enabled: flag.Bool(anonymousBrowsingFlag, enabled,
			"Let visitors browse a part of the directory without signing in, through an anonymous LDAP bind."),
		baseDN: flag.String(anonymousBaseDNFlag, envStringOrDefault("LDAP_ANONYMOUS_BASE_DN", ""),
			"Base DN of the entries that anonymous visitors may see. Required with --anonymous-browsing."),
		attributes: flag.String(anonymousAttributesFlag, envStringOrDefault("LDAP_ANONYMOUS_ATTRIBUTES", ""),
			"Comma-separated attributes that anonymous visitors may see. Required with --anonymous-browsing."),
		withRestriction: flag.Bool(anonymousWithRestrictionsFlag, withRestriction,
			"Permit --anonymous-browsing beside --allowed-users or --allowed-groups."),
	}, nil
}

// scope validates the parsed flags; restricted is whether the sign-in is.
func (f *anonymousFlags) scope(directoryBase string, restricted bool) (AnonymousBrowsing, error) {
	return parseAnonymousBrowsing(*f.enabled, *f.baseDN, *f.attributes, directoryBase, restricted, *f.withRestriction)
}

// attributeName is an attribute description without options (RFC 4512). It
// excludes the selectors "*", "+" and "1.1", which would widen the list.
var attributeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

// parseAnonymousBrowsing validates the scope of anonymous browsing. Nothing of
// it has a default: an operator who opens the pages names what they show. With
// a login restriction in place they open only when withRestriction says so,
// because they show directory data to people the restriction keeps out.
func parseAnonymousBrowsing(
	enabled bool, baseDN, attributes, directoryBase string, restricted, withRestriction bool,
) (AnonymousBrowsing, error) {
	if !enabled {
		return AnonymousBrowsing{}, nil
	}

	if restricted && !withRestriction {
		return AnonymousBrowsing{}, ValidationError{
			Field: anonymousBrowsingFlag,
			Message: "the sign-in is restricted to configured users or groups; set --" + anonymousWithRestrictionsFlag +
				" to open anonymous browsing beside that restriction",
		}
	}

	baseDN = strings.TrimSpace(baseDN)
	if !atOrBelow(baseDN, directoryBase) {
		return AnonymousBrowsing{}, ValidationError{
			Field:   anonymousBaseDNFlag,
			Message: fmt.Sprintf("%q must be a DN at or below the base DN %q", baseDN, directoryBase),
		}
	}

	var names []string

	for entry := range strings.SplitSeq(attributes, ",") {
		name := strings.TrimSpace(entry)
		if name == "" {
			continue
		}

		if !attributeName.MatchString(name) {
			return AnonymousBrowsing{}, ValidationError{
				Field:   anonymousAttributesFlag,
				Message: fmt.Sprintf("%q is not the name of an attribute", name),
			}
		}

		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
			names = append(names, name)
		}
	}

	if len(names) == 0 {
		return AnonymousBrowsing{}, ValidationError{
			Field:   anonymousAttributesFlag,
			Message: "name at least one attribute that anonymous visitors may see",
		}
	}

	return AnonymousBrowsing{Enabled: true, BaseDN: baseDN, Attributes: names}, nil
}

// atOrBelow reports whether dn is base or lies below it. An empty dn does not.
func atOrBelow(dn, base string) bool {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return false
	}

	parsedBase, err := goldap.ParseDN(base)
	if err != nil {
		return false
	}

	return parsedBase.EqualFold(parsed) || parsedBase.AncestorOfFold(parsed)
}
