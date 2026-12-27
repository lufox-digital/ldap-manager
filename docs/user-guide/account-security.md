# Account security on the user page

The user page shows an "Account security" section: whether the account is locked, failed sign-in attempts, the last
password change, whether a change is required, and when the password expires. The rows are read-only and are also
shown in [read-only mode](configuration.md#global-read-only-mode). A locked account can be [unlocked](#unlocking-a-locked-account)
from the section, outside read-only mode.

Every signed-in user sees the section. The user page and the drawer open at once with a short placeholder ("Reading
the account security with your own sign-in"). The browser then loads the section on its own, from `/account-security/`
and the DN of the user, as an htmx fragment. The fragment also updates the "locked" badge in the page header, and
announces nothing: the section is no live region and focus stays where it is. Without JavaScript the placeholder holds a
link, "Show the account security", that opens the same page with the section read inline (`?security=inline`); the
page then waits for the directory.

The values are read with the signed-in user's own directory sign-in and never with the service account. At most one
read per session runs at a time: a second request of the same session waits for the first. The page waits at most
6 seconds for the whole read; after that every row reads "Unknown". Connecting (including the TLS handshake), the
sign-in on the connection (the bind) and every search end with that deadline, too. Inline
edits and group changes do not read the section; the drawer they return loads it again. If
the session has ended, the placeholder's request sends the browser to the sign-in page (`HX-Redirect`); any other
failure of the request shows the section with "Unknown" rows. If the directory rejects the session's password in any
of these steps, the section ends the session as every other page does, so an old tab does not keep signing in with a
stale password and lock the account. A rejection that arrives after the 6 seconds ends the session on the next
request. A user sees only what the directory lets that user read.

## Unlocking a locked account

When the section reads "Locked: Yes" and the lock is one that an unlock removes, it shows the failed sign-in attempts
and an **Unlock account** button. The button opens a confirmation: **Confirm unlock** sends the request. The
confirmation is a disclosure, so it works with the keyboard, with a screen reader and without JavaScript. One request
unlocks one account; there is no bulk unlock.

The unlock removes the lock and starts the failed attempts again. It never enables a disabled account and never
changes a password. Afterwards the section is read again and shows the state that was read, with the outcome above it.
If the account still reads as locked, the page says so.

What is unlocked, per directory:

| Directory | Lock the button removes | Not removed, no button |
| --- | --- | --- |
| Active Directory | the lockout (`lockoutTime` is set to 0) | |
| OpenLDAP with ppolicy | the lock stamp `pwdAccountLockedTime`; the overlay then also clears `pwdFailureTime` | a permanent administrative lock (stamp `000001010000Z`, shown as set by an administrator), a temporary lock after failed attempts (`pwdAccountTmpLockoutEnd`, ends by itself) and a validity window (`pwdStartTime`, `pwdEndTime`) |

When a temporary lock after failed attempts is in effect beside a lock stamp, the section names both and offers the
button: the unlock removes the stamp, and the account stays locked until the temporary lock ends.

A directory that does not support the unlock (neither Active Directory nor OpenLDAP with ppolicy) refuses it, and the
page says so.

### Who may unlock

The unlock runs with the signed-in user's own directory sign-in, the same as every other write of the application. The
directory decides. If it refuses, the page shows the refusal and nothing else happens: the application does not retry
with the service account, and the service account never unlocks. A user who may not change the lock in the directory
cannot unlock here, whatever the settings below say.

Three checks of the application come before the directory:

- `LDAP_UNLOCK_GROUP` (`--unlock-group`, optional): the DN of a group. If it is set, only its members may unlock.
  This is separate from `LDAP_ADMIN_GROUP`, which also opens the password expiry overview. A user is a member
  when the user's own `memberOf` names the group, or when the group's `member` list in the service account's cache
  lists the user (the same two records as the admin check). The cache holds groups of the classes `group` and
  `groupOfNames` and reads their `member` values, so a group that is only a `groupOfUniqueNames` is not in it. A member
  list that Active Directory returns in ranges (more than 1,500 members by default) is read completely. If reading a
  range still fails after the retries of the refresh, the refresh of the groups fails as a whole and the cache keeps
  the groups of the last successful refresh: until a refresh succeeds, the cached list still names a member removed
  outside LDAP Manager and misses one added there. If no refresh has succeeded since the start, the
  group is not in the cache. If the group is set and neither record names the user, but the group has no readable
  `member` list (no service account, the group is not in the cache, for example because the DN is mistyped, or its list
  is empty), the membership cannot be told, and the unlock is refused with the reason "cannot be checked right now". Set
  `memberOf` (the memberof overlay on OpenLDAP) or use a group with `member` values. A change of the
  group's members counts after the next refresh of the cache. The button is shown to
  everyone who sees a removable lock; the refusal names the reason.
- The lock: just before the write, the section is read once more with the acting user's sign-in, and only a lock it
  reads as removable is sent on. An account that does not read as locked, or whose lock state cannot be read, is not
  sent (`refused_not_locked`, `refused_state_not_readable`).
- Privileged accounts: an account with `adminCount=1`, or that is a member of `LDAP_ADMIN_GROUP`, may be unlocked only
  by an administrator (the same admin test as the password expiry overview). The test whether the acting user is an
  administrator needs the service account (`LDAP_READONLY_USER` and `LDAP_READONLY_PASSWORD`): without one, nobody is
  an administrator, whatever `LDAP_ADMIN_GROUP` says, and nobody can unlock an account that reads as privileged here.
  The application judges whether the target is privileged from what the acting user's own sign-in reads of it, never
  from the service account's cache. Membership counts when
  the target's `memberOf` names the admin group, or the admin group entry lists the target in `member` or
  `uniqueMember`; nested groups are not followed. On Active Directory, membership only through the primary group
  (`primaryGroupID`) appears in neither `memberOf` nor the member list, so such an account counts as not privileged: do
  not make `LDAP_ADMIN_GROUP` the primary group of any account, or use a protected built-in group, whose members
  AdminSDHolder protects. An account that the acting user cannot read is not unlocked.
  What the acting user's sign-in cannot read counts against the unlock, because a privileged target needs an
  administrator: if `LDAP_ADMIN_GROUP` is set and the sign-in cannot read that group (no such object, or no
  access) the unlock is refused with `refused_target_not_readable`, and on Active Directory the same happens when
  neither `memberOf` nor `adminCount` of the target comes back. Administrators are not affected. The cost: the
  sign-in of a helpdesk user needs read access to the admin group entry and to its `member` (or `uniqueMember`)
  values: the application reads them and compares the DNs itself (a `uniqueMember` without its `#...` suffix),
  and, when no value names the target, also asks the directory whether the group lists it, because the comparison
  can differ from the directory's. A member list that Active Directory returns in ranges is read completely; if that
  read fails, the unlock is refused with `refused_target_not_readable`. The target
  counts as listed if either says so; if the directory's answer fails or is refused, the group is not readable. A group
  whose member list comes back without either attribute counts as not readable, so an empty admin group must be
  readable as such (a group of `groupOfNames` always lists a member), and
  on Active Directory to `memberOf` or `adminCount` of the accounts it
  unlocks. An account without any group membership beyond the primary group, and without `adminCount`, is
  therefore left to administrators there.
  Active Directory keeps `adminCount` after an account has left a protected group, so a former administrator stays
  covered. OpenLDAP has no `adminCount`; there the check works only if `LDAP_ADMIN_GROUP` is set.
  Limit: an access rule that hides single `member` values of the admin group from some users (a value-level ACL on
  OpenLDAP) cannot be detected, because the directory's own answer to the filter then misses the value too. The sign-in
  of every user who may unlock must read the complete member list of the admin group; hiding single values is not
  supported. For that case the directory's write access rule on the lock attributes stays the control.
  Limit on Active Directory: an account whose `adminCount=1` is hidden from the user's sign-in, while its `memberOf`
  is readable and does not name `LDAP_ADMIN_GROUP`, counts as not privileged, because an absent `adminCount` and a
  hidden one look the same. Documented Active Directory behaviour, not checked by the application: AdminSDHolder
  normally resets the permissions of protected accounts, so rights delegated to a helpdesk on an OU do not reach them
  and the directory refuses the write
  ([Microsoft: protected accounts and groups, AdminSDHolder and SDProp](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)).

### Rights the unlock needs

The signed-in user needs these rights in the directory, in addition to reading the section:

- Active Directory: write access to the `lockoutTime` attribute of the user object (the library's documented
  requirement). Active Directory resets the permissions of protected accounts (`adminCount=1`), so rights delegated
  on an OU usually do not reach them.
- OpenLDAP with ppolicy: read and write access to `pwdAccountLockedTime`, and the right to read the entry's
  `pwdAccountLockedTime` and the schema (the root DSE's subschema) for the check of an account that is not locked. The
  Relax Rules control is not needed. The overlay itself removes `pwdFailureTime` when the lock stamp is deleted.
  The section reads the lock state again after the unlock with the rights of the "Locked" row in
  [Rights the fields need](#rights-the-fields-need); without read and search access to `pwdAccountTmpLockoutEnd` that
  read gives "Unknown", and the page says that the state could not be read afterwards.

### Security notes

- Unlocking an account resets its failed attempt counter, also while a password guessing attack runs against it. The
  failed attempts are shown next to the button for this reason. Every unlock request is logged.
- The log line of each unlock request, refused ones included, carries `event=account_unlock`, the acting user's DN
  (`actor`), the account's DN (`target`), `action=unlock` and a `result` such as `unlocked`,
  `refused_by_directory`, `refused_not_in_unlock_group`, `refused_unlock_group_not_checkable`,
  `refused_privileged_target`, `refused_target_not_readable`, `refused_state_not_readable`, `refused_not_locked`,
  `refused_administrative_lock`, `refused_not_supported`, `refused_invalid_dn`, `refused_target_not_found`,
  `refused_server_unavailable`, `outcome_unknown_timeout`, `outcome_unknown_connection`,
  `rejected_bad_request` or `failed`. A request that the application refuses before the unlock handler runs is logged
  too, with `refused_csrf` (expired or missing security token),
  `refused_read_only` or `refused_session` (no session; `actor` is then empty), and `target` is the DN the form
  sent. A directory refusal adds its numeric result code as `ldap_result`. The line never holds a password, an
  attribute value or the text of an error.
- The form is not offered for an account whose DN the unlock library rejects, and a request for such an account is
  answered with `refused_invalid_dn` and a readable text instead of a bare failure. A DN whose value ends in an escaped
  comma, such as `cn=Smith\,,ou=people`, is valid and gets the form.
- The request is a POST with the CSRF token, needs a signed-in session, and is refused with 403 in read-only mode.
- An unlock that gets no answer within 10 seconds, or whose connection fails after it was sent, may still have been
  applied. The page then says "Outcome unknown." and shows the state read afterwards. Only an answer of the directory
  itself counts as a refusal.
- The 10 seconds apply to the whole request: the read of the target, the read of the lock state and the write share one
  deadline, and the connection is opened within it. The request stops waiting for the write at that deadline, and the
  write ends by itself later. The page then shows the state read once more, which may take up to 2 seconds beyond the
  limit when the unlock used all of it, so that a request can take about 12 seconds in the worst case. The sign-in on
  each connection (the bind) ends with the limit, too.
- A form post without JavaScript is answered with a redirect (303) to the user page, with the section read in the same
  request, and the outcome is shown once, kept in the session like a flash message. A reload of that page asks for the
  page again, shows no outcome and does not send the unlock again.
- A page that was open too long shows "Not unlocked." with the reason in the section (an expired security token: reload
  the page), and an ended session leads to the sign-in page, instead of showing nothing.
- On Active Directory the failed attempt count is kept per domain controller. The re-read goes to the server the
  application is connected to, and it can show the old state until the change has replicated.

## What "Unknown" means

"Unknown" means the application could not establish the value. The directory did not answer in time, the account may
not read the attribute, or the directory does not provide it. It does not mean the value is fine.

A row such as "None recorded" means the directory returned the attribute without a failure. A directory that hides
the attribute from the signed-in user, such as `pwdFailureTime`, gives the same answer, so that row can show "None
recorded" for an attribute the user may not read. The row says so in its detail line. The "Locked" row of OpenLDAP
reads "No lock recorded" only when the lock attributes are provably absent (see below); a lock attribute the user may
not read gives "Unknown".

## Supported directories

- Active Directory: set `LDAP_IS_AD=true`.
- OpenLDAP with the `ppolicy` overlay: any other directory is read as OpenLDAP.
- Other directories, such as eDirectory, are not detected and not supported. They have none of the attributes below,
  so every row reads "Unknown". The section says so.

## Rights the fields need

The signed-in user needs read access to these attributes of the displayed entry.

| Row | Active Directory | OpenLDAP with ppolicy |
| --- | --- | --- |
| Locked | `msDS-User-Account-Control-Computed` (lock bit), `lockoutTime` for the time | read and search access to `pwdAccountLockedTime`, `pwdAccountTmpLockoutEnd`, `pwdPolicySubentry`, `pwdLastSuccess` and `pwdChangedTime`, the subschema named by the root DSE, `pwdStartTime`, `pwdEndTime`, and `pwdLockout`, `pwdLockoutDuration`, `pwdMaxIdle`, `pwdAttribute` of the policy entry (read and search access to the first three) |
| Failed sign-in attempts | `badPwdCount`, `badPasswordTime` | `pwdFailureTime` |
| Last password change | `pwdLastSet` | `pwdChangedTime` |
| Password change required | `msDS-User-Account-Control-Computed` (password expired bit) | `pwdReset` of the entry and `pwdMustChange` of the policy entry |
| Password expires | `msDS-UserPasswordExpiryTimeComputed` | `pwdChangedTime`; read and search access to `pwdPolicySubentry` of the entry and to `pwdMaxAge` of the policy entry |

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

The password expires row and the password expiry report (`/password-expiry`) both show what `PasswordExpiryFor` of
[simple-ldap-go](https://github.com/lufox-digital/simple-ldap-go) answers. On OpenLDAP that is `pwdChangedTime` plus the
`pwdMaxAge` of the policy. A `pwdMaxAge` of 0 or a policy that provably has none reads "Never". When the user may not
read the policy, its `pwdMaxAge` or the reference to it, the row reads "Unknown" and names what is not readable. An
attribute without a value is provably absent only for an account that may search it.

[ms-adts-computed]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b80798ae-1f8c-4d30-9d80-a1f3281e96e2

OpenLDAP decides whether an account is locked in this order (`account_locked()` in slapd 2.6.15). The section
reads the lock with `AccountLockStateFor` of [simple-ldap-go](https://github.com/lufox-digital/simple-ldap-go), which
follows that function for the lock attributes, and adds the checks the library does not make:

- A `pwdStartTime` in the future or that cannot be parsed locks the account, and so does a `pwdEndTime` that has
  passed or cannot be parsed. This holds whatever the policy or the library says.
- Everything below counts only while the policy has `pwdLockout` set to TRUE. A policy without `pwdLockout` does
  not lock: a recorded stamp then reads "No", with the note that the policy does not enforce lockout.
- A `pwdAccountTmpLockoutEnd` in the future is a temporary lock after failed sign-ins.
- If the policy has `pwdMaxIdle`, slapd locks an account unused for longer than that (measured from `pwdLastSuccess`,
  else `pwdChangedTime`), but only where the database records last binds. A client cannot see that setting, so when
  the limit has passed the row reads "Unknown", unless a lock already applies. A limit that has not passed changes
  nothing.
- A stamp of `000001010000Z` (time 0) is a permanent administrative lock.
- A stamp in the future is not yet in effect, whatever the duration. The row reads "No" and says when the lock starts.
- Otherwise the lock lasts for `pwdLockoutDuration` seconds after the stamp. A duration of 0, or no
  `pwdLockoutDuration` at all, means until an administrator removes it.

When a stamp and a temporary lock are both in effect, the row names both.

The library reads an account as not locked only when every lock attribute without a value is provably absent: a base
search with the filter `(!(attribute=*))` matches the entry, which needs search access to the attribute, and for
`pwdAccountLockedTime` the subschema must define it. The same holds for a `pwdLockout` or `pwdLockoutDuration` that
the policy entry does not show. Where it cannot prove that, or cannot read the policy, the row reads "Unknown" and
names the recorded stamp and the reason. The page proves the same for the idle limit: when the user may not read
`pwdMaxIdle` of the policy, or the time the limit counts from (`pwdLastSuccess`, else `pwdChangedTime`), the row reads
"Unknown". An entry that provably has neither time is not limited, as in slapd, and neither is one whose directory does
not define `pwdMaxIdle`. An unreadable `pwdStartTime` or `pwdEndTime` reads as absent.

OpenLDAP returns `pwdPolicySubentry` only when it is stored in the user entry. A user who gets the policy only from
the overlay's `olcPPolicyDefault` has no policy this page can name, so the lock and expiry rows read "Unknown" for
that user. Store `pwdPolicySubentry` on the entries to get values.
