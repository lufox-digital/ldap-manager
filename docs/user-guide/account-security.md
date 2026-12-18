# Account security on the user page

The user page shows an "Account security" section: whether the account is locked, failed sign-in attempts, the last
password change, whether a change is required, and when the password expires. The section is read-only. It is also
shown in [read-only mode](configuration.md#global-read-only-mode).

Every signed-in user sees the section. The user page and the drawer open at once with a short placeholder ("Reading
the account security with your own sign-in"). The browser then loads the section on its own, from `/account-security/`
and the DN of the user, as an htmx fragment. The fragment also updates the "locked" badge in the page header, and
announces nothing: the section is no live region and focus stays where it is. Without JavaScript the placeholder holds a
link, "Show the account security", that opens the same page with the section read inline (`?security=inline`); the
page then waits for the directory.

The values are read with the signed-in user's own directory sign-in and never with the service account. At most one
read per session runs at a time: a second request of the same session waits for the first. The page waits at most
6 seconds for the whole read; after that every row reads "Unknown". Connecting (including the TLS handshake) and
every search end with that deadline, too. One step has no limit of its own: the sign-in (bind) to a server that
accepts the connection and never answers it. Neither the library nor the connection it opens allows a timeout
there. Such a read stays pending and the session's next section requests read "Unknown" until it ends. Inline
edits and group changes do not read the section; the drawer they return loads it again. If
the session has ended, the placeholder's request sends the browser to the sign-in page (`HX-Redirect`); any other
failure of the request shows the section with "Unknown" rows. If the directory rejects the session's password in any
of these steps, the section ends the session as every other page does, so an old tab does not keep signing in with a
stale password and lock the account. A rejection that arrives after the 6 seconds ends the session on the next
request. A user sees only what the directory lets that user read.

## What "Unknown" means

"Unknown" means the application could not establish the value. The directory did not answer in time, the account may
not read the attribute, or the directory does not provide it. It does not mean the value is fine.

A row such as "None recorded" or "No lock recorded" means the directory returned the attribute without a lock or
failure. A directory that hides the attribute from the signed-in user, such as `pwdFailureTime` or
`pwdAccountLockedTime`, gives the same answer, so those rows can show "None recorded" or "No lock recorded" for an
attribute the user may not read. Each of these rows says so in its detail line.

## Supported directories

- Active Directory: set `LDAP_IS_AD=true`.
- OpenLDAP with the `ppolicy` overlay: any other directory is read as OpenLDAP.
- Other directories, such as eDirectory, are not detected and not supported. They have none of the attributes below,
  so every row reads "Unknown". The section says so.

## Rights the fields need

The signed-in user needs read access to these attributes of the displayed entry.

| Row | Active Directory | OpenLDAP with ppolicy |
| --- | --- | --- |
| Locked | `msDS-User-Account-Control-Computed` (lock bit), `lockoutTime` for the time | `pwdAccountLockedTime`, `pwdStartTime`, `pwdEndTime`, `pwdAccountTmpLockoutEnd`, `pwdLastSuccess`, `pwdChangedTime`, `pwdPolicySubentry`, and `pwdLockout`, `pwdLockoutDuration`, `pwdMaxIdle`, `pwdAttribute` of the policy entry |
| Failed sign-in attempts | `badPwdCount`, `badPasswordTime` | `pwdFailureTime` |
| Last password change | `pwdLastSet` | `pwdChangedTime` |
| Password change required | `msDS-User-Account-Control-Computed` (password expired bit) | `pwdReset` of the entry and `pwdMustChange` of the policy entry |
| Password expires | `msDS-UserPasswordExpiryTimeComputed` | `pwdChangedTime` and `pwdMaxAge` of the policy entry |

Active Directory keeps `lockoutTime` after a lock ended, so the section reads the lock state from the computed
attribute and not from `lockoutTime`. The failed attempt count is kept per domain controller. A count of 0 is also
what Active Directory returns when it has no record.

The password change required row follows the directory's own rule. Active Directory sets the `UF_PASSWORD_EXPIRED`
bit (0x800000) of the computed attribute `msDS-User-Account-Control-Computed` when the password has expired or has to
be changed at the next sign-in. A `pwdLastSet` of 0 alone does not force a change on an account whose password never
expires (`DONT_EXPIRE_PASSWORD`); see [MS-ADTS 3.1.1.4.5.17][ms-adts-computed]. If that attribute is not readable, the
row reads "Unknown". OpenLDAP (slapd 2.6.15, `ppolicy.c`) requires a change only when the policy has `pwdMustChange`
TRUE and the entry has `pwdReset` TRUE. Without `pwdMustChange` in the policy the row reads "Unknown", because a
missing attribute cannot be told from one the user may not read.

[ms-adts-computed]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b80798ae-1f8c-4d30-9d80-a1f3281e96e2

OpenLDAP decides whether an account is locked in this order (`account_locked()` in slapd 2.6.15). The section
follows it step by step:

- A `pwdStartTime` in the future or that cannot be parsed locks the account, and so does a `pwdEndTime` that has
  passed or cannot be parsed. This holds whatever the policy says.
- Everything below counts only while the policy has `pwdLockout` set to TRUE.
- A `pwdAccountTmpLockoutEnd` in the future is a temporary lock after failed sign-ins.
- If the policy has `pwdMaxIdle`, slapd locks an account unused for longer than that (measured from `pwdLastSuccess`,
  else `pwdChangedTime`), but only where the database records last binds. A client cannot see that setting, so when
  the limit has passed the row reads "Unknown", unless the lock stamp already locks the account. A limit that has not
  passed changes nothing.
- A stamp of `000001010000Z` (time 0) is a permanent administrative lock.
- A stamp in the future is not yet in effect, whatever the duration. The row reads "No" and says when the lock starts.
- Otherwise the lock lasts for `pwdLockoutDuration` seconds after the stamp. A duration of 0, or no
  `pwdLockoutDuration` at all, means until an administrator removes it.

A missing attribute cannot be told from one the signed-in user may not read, so an unreadable `pwdStartTime`,
`pwdEndTime`, `pwdAccountTmpLockoutEnd`, `pwdLastSuccess` or `pwdMaxIdle` reads as absent. Because slapd treats
a missing `pwdLockout` as FALSE, the lock row reads "Unknown" when the policy shows no `pwdLockout`. It also reads
"Unknown" when `pwdLockout`, `pwdLockoutDuration` or `pwdMaxIdle` has a value this page cannot read (not TRUE or
FALSE, not a whole number of seconds, or negative), and when no policy is readable at all; the row then names the
recorded stamp. A `pwdLockoutDuration` hidden from the signed-in user reads as absent, which means a lock until an
administrator acts. Temporary delays set with `pwdMinDelay` are not shown.

OpenLDAP returns `pwdPolicySubentry` only when it is stored in the user entry. A user who gets the policy only from
the overlay's `olcPPolicyDefault` has no policy this page can name, so the lock and expiry rows read "Unknown" for
that user. Store `pwdPolicySubentry` on the entries to get values.
