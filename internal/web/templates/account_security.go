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

// LockKind says whether the lock a "Locked: Yes" row reports is one that an
// unlock removes. Only the row of the lock state sets it.
type LockKind string

const (
	// LockNone is the kind of every row that is not a lock reading.
	LockNone LockKind = ""
	// LockLiftable is a lock that the unlock removes: an Active Directory
	// lockout, or the lock stamp of the OpenLDAP password policy.
	LockLiftable LockKind = "liftable"
	// LockAdministrative is a lock an administrator set on purpose (OpenLDAP
	// lock stamp of time 0). The page offers no way to remove it.
	LockAdministrative LockKind = "administrative"
	// LockOther is a lock the unlock does not remove, such as an account
	// validity window or a temporary lock after failed attempts.
	LockOther LockKind = "other"
)

// AccountSecurityRow is one line of the account security section.
type AccountSecurityRow struct {
	Label  string
	Value  string
	Detail string
	Level  SecurityLevel
	// Lock is set on the "Locked" row only.
	Lock LockKind
}

// UnlockOffer is the form that unlocks the account. The section carries it
// only when the live read shows a lock the unlock removes and the deployment
// allows directory writes; the template shows the form whenever it is set.
type UnlockOffer struct {
	TargetDN  string
	CSRFToken string
	// Name is the account's name for the confirmation text.
	Name string
}

// UnlockResult is the outcome of an unlock request, shown above the section's
// rows. Refused is set when the account was not unlocked.
type UnlockResult struct {
	// Title leads the result: "Unlock sent.", "Not unlocked." or "Outcome
	// unknown.", so the state never rests on the colour of the border.
	Title   string
	Message string
	// Refused marks a result that needs attention.
	Refused bool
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
	// LockKind is the kind of the lock the "Locked" row reports; LockNone
	// unless Locked.
	LockKind LockKind
	// LockKnown is true when the "Locked" row states a lock or none, false when
	// the live read could not establish it.
	LockKnown bool
	// Failed is the value of the failed sign-in attempts row.
	Failed string
	// Note explains a reading that failed as a whole; the rows then read Unknown.
	Note string
	// Unlock is the unlock form; nil renders none.
	Unlock *UnlockOffer
	// Result is the outcome of the unlock request this section answers.
	Result *UnlockResult
}
