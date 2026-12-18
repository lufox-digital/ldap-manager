# Account security on the user page

The user page shows an "Account security" section: whether the account is locked, failed sign-in attempts, the last
password change, whether a change is required, and when the password expires. The section is read-only. It is also
shown in [read-only mode](configuration.md#global-read-only-mode).

Every signed-in user sees the section. The values are read when the page opens, with the signed-in user's own
directory sign-in and never with the service account. A user sees only what the directory lets that user read.

## What "Unknown" means

"Unknown" means the application could not establish the value. The directory did not answer in time, the account may
not read the attribute, or the directory does not provide it. It does not mean the value is fine. An unreadable
attribute is never shown as "No" or "None".

A row such as "None recorded" or "No lock recorded" means the directory returned the attribute without a lock or
failure. On a directory that hides these attributes from the signed-in user the same text can also appear, so each of
these rows says so in its detail line.

## Supported directories

- Active Directory: set `LDAP_IS_AD=true`.
- OpenLDAP with the `ppolicy` overlay: any other directory is read as OpenLDAP.
- Other directories, such as eDirectory, are not detected and not supported. They have none of the attributes below,
  so every row reads "Unknown". The section says so.

## Rights the fields need

The signed-in user needs read access to these attributes of the displayed entry.

| Row | Active Directory | OpenLDAP with ppolicy |
| --- | --- | --- |
| Locked | `msDS-User-Account-Control-Computed` (lock bit), `lockoutTime` for the time | `pwdAccountLockedTime`, `pwdPolicySubentry`, and `pwdLockout`, `pwdLockoutDuration`, `pwdAttribute` of the policy entry |
| Failed sign-in attempts | `badPwdCount`, `badPasswordTime` | `pwdFailureTime` |
| Last password change | `pwdLastSet` | `pwdChangedTime` |
| Password change required | `pwdLastSet` (value 0) | `pwdReset` |
| Password expires | `msDS-UserPasswordExpiryTimeComputed` | `pwdChangedTime` and `pwdMaxAge` of the policy entry |

Active Directory keeps `lockoutTime` after a lock ended, so the section reads the lock state from the computed
attribute and not from `lockoutTime`. The failed attempt count is kept per domain controller. A count of 0 is also
what Active Directory returns when it has no record.

OpenLDAP evaluates a lock stamp like this: the lock counts only while the policy has `pwdLockout` set to TRUE. A stamp
of `000001010000Z` (time 0) is a permanent administrative lock. Otherwise the lock lasts for `pwdLockoutDuration`
seconds after the stamp, and a duration of 0 means until an administrator removes it. If the policy entry or its
attributes are not readable, the lock row reads "Unknown" and names the recorded stamp. Temporary delays set with
`pwdMinDelay` are not shown.

OpenLDAP returns `pwdPolicySubentry` only when it is stored in the user entry. A user who gets the policy only from
the overlay's `olcPPolicyDefault` has no policy this page can name, so the lock and expiry rows read "Unknown" for
that user. Store `pwdPolicySubentry` on the entries to get values.
