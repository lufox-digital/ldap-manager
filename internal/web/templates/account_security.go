package templates

// SecurityLevel says how a value of the account security section is drawn.
// The text of the value always says the same thing; the level only adds a
// badge colour.
type SecurityLevel string

const (
	// SecurityNeutral is a plain value without a badge.
	SecurityNeutral SecurityLevel = ""
	// SecurityAlert marks a state that blocks the account, such as a lock.
	SecurityAlert SecurityLevel = "alert"
	// SecurityWarn marks a state that needs attention, such as an expired password.
	SecurityWarn SecurityLevel = "warn"
	// SecurityUnknown marks a value the directory did not give to the signed-in user.
	SecurityUnknown SecurityLevel = "unknown"
)

// AccountSecurityRow is one line of the account security section.
type AccountSecurityRow struct {
	Label  string
	Value  string
	Detail string
	Level  SecurityLevel
}

// AccountSecurityVM is the read-only account security section of a user. It
// is read live with the signed-in user's own bind, so it holds only what the
// directory lets that user read.
type AccountSecurityVM struct {
	Rows []AccountSecurityRow
	// Locked is true only when the live read shows the account locked now.
	Locked bool
	// MustChange is true only when the live read shows that a password change
	// is required (the "Password change required" row reads Yes).
	MustChange bool
	// Note explains a reading that failed as a whole; the rows then read Unknown.
	Note string
}
