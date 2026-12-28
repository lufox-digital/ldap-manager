# Configuration Reference

Complete guide to configuring LDAP Manager for different environments and use cases.

## Configuration Methods

LDAP Manager supports multiple configuration approaches with the following precedence order:

1. **Command-line flags** (highest priority)
2. **Environment variables**
3. **`.env.local` file**
4. **`.env` file**
5. **Default values** (lowest priority)

LDAP Manager reads both files from its working directory and skips a file that does not exist. A file that exists and
cannot be read, for example because of a syntax error, stops the start, and so does a link to a missing file.

## Required Configuration

These settings must be configured for LDAP Manager to function:

### LDAP Connection Settings

| Setting           | Environment Variable     | CLI Flag              | Description                            | Example                       | Required |
| ----------------- | ------------------------ | --------------------- | -------------------------------------- | ----------------------------- | -------- |
| LDAP Server       | `LDAP_SERVER`            | `--ldap-server`       | LDAP server URI with protocol and port | `ldaps://dc1.example.com:636` | Yes      |
| Base DN           | `LDAP_BASE_DN`           | `--base-dn`           | Base Distinguished Name for searches   | `DC=example,DC=com`           | Yes      |
| Readonly User     | `LDAP_READONLY_USER`     | `--readonly-user`     | Service account username               | `readonly`                    | No       |
| Readonly Password | `LDAP_READONLY_PASSWORD` | `--readonly-password` | Service account password               | `secure_password123`          | No       |

### Operating Modes

LDAP Manager supports two operating modes based on whether a service account is configured:

**Service Account Mode** (both `LDAP_READONLY_USER` and `LDAP_READONLY_PASSWORD` set):

- Background cache refreshes LDAP data every 30 seconds. When the directory refuses the login of the service account, the
  refresh [pauses](../operations/troubleshooting.md#symptom-service-account-authentication-failed)
- Health checks verify LDAP connectivity
- Service account used for initial user lookup during authentication and for the admin check, which decides who may open
  the password expiry overview and who may unlock a privileged account
- Pages still read the directory with the logged-in user's own credentials, so users see only what the directory lets
  them read

**Per-User Credentials Mode** (no service account configured):

- Each request uses the logged-in user's own LDAP credentials
- No background cache (each user's directory read is reused for 30 seconds)
- Health checks report simplified status
- Nobody is an administrator, whatever `LDAP_ADMIN_GROUP` says, because the admin check needs the service account: the
  password expiry overview is closed, and an account that the application recognises as privileged cannot be unlocked
- Requires Active Directory with UPN-based authentication (`user@domain`)
- Users must have sufficient LDAP permissions to read directory data

### Global Read-Only Mode

Set `LDAP_READ_ONLY_MODE=true` or pass `--read-only-mode` to disable LDAP writes through the web app, including for
users with write access in the directory. The default is `false`.

The app hides LDAP write controls and rejects requests to its LDAP write routes with HTTP 403. Sign-in, browsing,
searching, personal pins and the export stay available; the list pages keep their row selection, with export as
its only action. This setting works with either service-account configuration.

### Restricting who may sign in

By default, every user the directory authenticates can use LDAP Manager. Two options narrow this without changing any
LDAP permission:

```bash
# Usernames, separated by commas
LDAP_ALLOWED_USERS=ab,ks
# Group DNs, separated by semicolons, because a DN contains commas
LDAP_ALLOWED_GROUPS='cn=LDAP-Manager-Access,ou=Groups,dc=example,dc=com;cn=IT-Admins,ou=Groups,dc=example,dc=com'
```

The flags are `--allowed-users` and `--allowed-groups`. A user is admitted when **either** option names them. To admit
the administrators, put the DN of `LDAP_ADMIN_GROUP` into `LDAP_ALLOWED_GROUPS`; being an administrator does not admit
anyone by itself.

- **Usernames** are compared without regard to ASCII case. A name counts only when the directory has a user with that
  username (`sAMAccountName`, or `uid` in other directories) and this user is the one who signs in. Another entry that
  signs in with the same name, such as `cn=ab` directly below the base DN, is not admitted by it. The account that
  looks up the name must be able to read the user's entry (see "Who reads" below); otherwise the user is refused.
- **Accounts without a user entry**, such as the root account `cn=admin` of OpenLDAP, cannot be admitted by name. Make
  the DN of the account a member of a group in `LDAP_ALLOWED_GROUPS`.
- **Groups** are read from the group entry (`member` or `uniqueMember`), not from the user's `memberOf`. Only direct
  members count: nested groups are not followed, and neither are `memberUid` lists or the primary group of an Active
  Directory user. A `uniqueMember` value has to be the plain DN: with the optional identifier after it, as in
  `cn=ab,dc=example,dc=com#'0101'B`, it does not admit the user.
- **Quoting:** put the group list in single quotes in a shell and in a `.env` file that LDAP Manager or Docker Compose
  reads. A shell ends the value at an unquoted `;`, and LDAP Manager removes the backslash of an escape inside double
  quotes. `docker run --env-file` keeps quotes as part of the value, so leave them out there: a username or a list
  of them in quotes and a group DN that starts with a quote stop the start. A semicolon that belongs to a DN is
  written `\;` or `\3B`. A username that contains a comma, a semicolon or an equals sign cannot be listed; admit that
  user through a group.
- **Fail closed:** a value that is set but names nobody, or a group that is no DN, stops the start. When the directory
  cannot answer whether a user is admitted, the user is refused: it is unreachable, it rejects the service account, or a
  configured group does not exist. In the last case another configured name or group can still admit the user. The log
  names the cause.
- **Who reads** the groups and looks up the usernames: the service account (`LDAP_READONLY_USER`), or the user's own bind
  when none is configured. That account must be allowed to read the member list; if it cannot, nobody is admitted
  through the group. The check signs in on connections of its own, which the `LDAP_POOL_*` options do not limit. After
  a change of the service account's password, restart LDAP Manager with the new one: until then every check fails.

The restriction applies to every way of signing in, including the direct bind of accounts such as `cn=admin`, and to
every page and JSON route behind the sign-in. It is checked at the sign-in and again during the session; an answer is
reused for 30 seconds. A user who is removed from the group, or a session kept by `PERSIST_SESSIONS` across a restart with
a new restriction, therefore loses access at the next request after that time and goes back to the sign-in page. If the
check cannot be completed during a session, the request is refused with HTTP 503, the session stays, and the check is
repeated after 5 seconds. The account security section shows every value as unknown in the meantime.

A refused sign-in shows "Your account is not permitted to use LDAP Manager" and counts as a failed attempt for the login
rate limiter. A sign-in whose permission could not be checked says so (HTTP 503) and is not counted. Both are logged as
`login refused by the login restriction`.

Whoever can change the members of a listed group, or the username of an entry, decides who may sign in.

### Anonymous browsing

An operator can open a part of the directory to visitors who do not sign in, for example a staff directory with names,
departments and extensions. It is off by default. Three options turn it on, and none of them has a default scope:

```bash
LDAP_ANONYMOUS_BROWSING=true
# Only entries at or below this DN; it must lie at or below LDAP_BASE_DN
LDAP_ANONYMOUS_BASE_DN='ou=Staff,dc=example,dc=com'
# Only these attributes, in the order of the columns; no wildcards
LDAP_ANONYMOUS_ATTRIBUTES='cn,departmentNumber,telephoneNumber'
```

`docker run --env-file` keeps quotes as part of a value, so leave them out there.

The flags are `--anonymous-browsing`, `--anonymous-base-dn` and `--anonymous-attributes`. The sign-in page then offers
**Browse anonymously**. Visitors get the list with a search (`/guest`), a page per entry (`/guest/entry/<id>`) and the
list as JSON (`/api/guest.json`). Every other page with directory data, all changes, pins and the administration still
need a sign-in.

- **Own connection.** LDAP Manager reads this part with an anonymous LDAP bind, without a name and a password. The access
  rules of the directory apply on top of the two lists. It never uses the service account or a signed-in user's data
  for it, and keeps the result in a cache of its own, for 30 seconds. A rule of the directory that depends on the
  address of the client, such as `by peername.ip=… read` in OpenLDAP, sees the address of LDAP Manager and not that of
  the visitor.
- **Unavailable.** When the directory refuses the anonymous bind or the search, or shows no entry, the pages say that
  anonymous browsing is unavailable (HTTP 503). The log names the cause. Active Directory refuses anonymous searches
  unless they are enabled in the forest.
- **No DNs.** A DN spells out attribute values, so the pages show none and name an entry by a random-looking id. The id
  changes when LDAP Manager restarts, so a bookmark of an entry does not outlive a restart. Each instance has ids of its
  own, so with several instances the address of an entry opens only on the instance that made it, and the others do not
  find it. The first column holds the name of the entry: its value of the first listed attribute, or of the next one
  that it has. The value of an attribute such as `member` or `manager` is a DN, and visitors see it when you list that
  attribute.
- **Search** looks only at the values that visitors may see.
- **Names.** Write each attribute as the directory returns it. A directory may answer an alias such as `streetAddress`
  with its main name `street`, and the column of the alias then stays empty. Write the base DN the same way. The pages
  show the labels of [`attribute_labels`](directory-browser.md#attribute-labels); the JSON answer keeps the names.
- **Secrets.** A known password or key attribute, for example `userPassword`, stops the start. The list of these names
  is fixed and does not know the attributes of your own schema.
- **Limits.** One reading keeps at most 10,000 entries and 200 values per attribute. A list shows the first 200 matches
  with 5 values per cell, and a size limit of the directory for anonymous binds can cut the list. The page says so in
  each case. Only the first column gives no such note: it shows one value; the page of the entry shows the others.
- **Request limit.** One client address may send 120 requests to the three guest addresses at once, then one every half
  second. The count recovers at the same rate. A request above the limit gets 429 with a `Retry-After` header; the pages
  say when to try again, and the JSON address answers with JSON. Visitors behind one NAT address share the limit, which
  has room for 40 people who look up somebody at the same moment, and 40 more each minute. An IPv6 address counts
  together with its whole `/64`. The address is the one that the sign-in limit uses, so behind a proxy it depends on
  `TRUSTED_PROXIES`: when a proxy is missing there, all visitors behind it share one limit. See
  [Production setup](../../README.md#production-setup). The limit has its own counters: guest requests do not count for
  the sign-in or for the directory search of signed-in users, and failed sign-ins do not count for the guest pages. Each
  instance of LDAP Manager counts for itself. The limit slows down collecting the opened entries and does not prevent
  it. It has no setting.
- **Beside a sign-in restriction.** With `LDAP_ALLOWED_USERS` or `LDAP_ALLOWED_GROUPS`, anonymous browsing would show
  directory data to people whom the restriction keeps out. The start stops unless
  `LDAP_ANONYMOUS_WITH_LOGIN_RESTRICTION=true` (`--anonymous-with-login-restriction`) permits both.

### Unlocking accounts

A locked account can be unlocked from the "Account security" section of the user page, outside read-only mode. The
unlock runs with the signed-in user's own directory sign-in, so the directory decides who may do it. Set
`LDAP_UNLOCK_GROUP` (`--unlock-group`) to a group DN to narrow this to the members of that group. It is separate from
`LDAP_ADMIN_GROUP` and needs the service account (`LDAP_READONLY_USER`): without one, every unlock is refused while the
group is set. If the membership cannot be checked, the unlock is refused too. The default is empty. See
[Account security](account-security.md#unlocking-a-locked-account) for the rights, the privileged-account rule and the
log line.

### Direct members

One rule decides who is a direct member of a group, on every page and in every filter, count, graph and export: an entry
is a member when the group's member list names it, or when the entry's own `memberOf` names the group. A directory can
hold only one of the two records: OpenLDAP fills `memberOf` only with the memberof overlay, and a member list can be
hidden from the signed-in user. Nested groups are not followed, and the primary group of an Active Directory user appears
in neither record.

**The member count** in the group list, its table and its sort, on the group page, in the graph and in the export is the
number of direct members of every kind: users, computers and groups, each once. It includes members whose entry the
signed-in user may not read. When not all members are users, the group page says how many of each kind there are.

**Memberships that only `memberOf` records** are marked "not on the member list" on the group, user and computer page.
The group's member list, as far as the signed-in user can read it, does not name the member. Two causes are known: the
memberof overlay of OpenLDAP was switched off and left old values behind, or the member list is hidden from the user.
The pages offer no removal for such a membership, because a removal changes the member list and the directory refuses
to remove a name that is not on it. The add forms offer the entry, and adding it writes it to the list; a directory
whose hidden list holds it already answers that the membership is in place. An old `memberOf` value stays in the
directory also after the member was added and removed again, and the membership then comes back when the pages read
the directory the next time. The value has to be corrected in the directory.

The list of users filtered by a group shows these members too. When a removal of selected users fails for some of them,
the next page says how many were removed and gives the reason of the first failure. The log names every failed user.

The admin check uses the same rule. The restriction of the sign-in (`LDAP_ALLOWED_GROUPS`) reads the group's member list
only; see [Restricting who may sign in](#restricting-who-may-sign-in).

### Membership cycles

LDAP Manager refuses to add a group to a group when that would make a group a member of itself, directly or through
other groups. This holds for every form and route that writes a membership. The group page, the user page and the list
page after a bulk action name this reason when an entry was refused. The hierarchy is read from the directory when the request
arrives, so a change made elsewhere before that counts. When it cannot be read for an entry, that entry is not added.

The check reads with the signed-in user's own directory sign-in, never with the service account, because a refusal based
on hidden memberships would disclose them. It therefore has limits:

- A cycle is not detected when nothing that the user can read shows the link, for example because a group in the middle
  is hidden.
- A group that a `memberOf` value names but the user cannot read is compared by its name, without regard to case and
  extra spaces. Other spellings of the same name are not recognised.
- A group outside `LDAP_BASE_DN`, or on another server, counts only when a `memberOf` value names it. Memberships that
  only its own member list records are not found.
- Two requests at the same time can still close a cycle together, because LDAP cannot join the check and the change into
  one step.

### Export

Every signed-in user can download the users, groups, and computers lists as CSV, JSON or LDIF. Set `DISABLE_EXPORT=true`
or pass `--disable-export` to turn the export off; the default is `false`. When it is off, the list pages show no export
controls and the export routes answer HTTP 403.

Set `EXPORT_MAX_ENTRIES` or pass `--export-max-entries` to cap how many entries one export may hold; the default `0`
sets no cap, and a negative value stops the start. An export of more entries, from the list header or from a
selection and in any format, is refused with HTTP 422 and a message to narrow the filters or select fewer entries; the
server never sends part of the file. The log records the refusal as `directory export refused: too many entries`, with
the number of entries (`rows`) and the cap (`max`). 422 and not 413, because 413 here means a request body that is too
large, and the filter export has no body. Without a cap, an export holds what the list shows, so the directory
server's size limit bounds it as it bounds the list (see [Directory Size Limits](#directory-size-limits)).

The export reads the signed-in user's own directory view, like every page, so the file never holds an entry or a group
membership that user cannot read. Two controls produce a file:

- **Export CSV** in the header of the list view downloads the rows the list shows: its filters and the text typed into
  the filter field. Its address is `/export/users.csv`, `/export/groups.csv` or `/export/computers.csv` with the
  list's query parameters, plus `q` for the typed text. **Options** beside it chooses the format (CSV, JSON or LDIF;
  the link's label and address follow, as `.json` or `.ldif` in place of `.csv`) and the columns, all checked by
  default. A column choice is sent as `columns` with the column keys listed below, separated by commas; a key the list
  has no column for is refused with HTTP 400.
- **Export selected** in the selection bar downloads the selected rows, in the format and with the columns chosen under
  **Options**. Selected entries that no longer exist or that the user may not read are left out, and the bar says how
  many. A selection must fit the server's 4 KiB request limit, which holds a few dozen entries depending on the length
  of their DNs; for more, the bar points to the filter export.

The columns, with their keys: Users: name (`cn`), username (`username`: `sAMAccountName` on Active Directory, `uid` or
else `cn` on other servers), display name (`displayName`), email (`mail`), title (`title`), department (`department`),
description (`description`), enabled (`enabled`), last logon (`lastLogon`, UTC, RFC 3339), member of (`memberOf`), DN
(`dn`). Groups: name, description, member count (`memberCount`), member of, DN. Computers: name, account name
(`accountName`: `sAMAccountName` on Active Directory, else `cn`), DNS host name (`dNSHostName`), operating system
(`operatingSystem`), OS version (`operatingSystemVersion`), description, enabled, last logon, member of, DN. "Member of"
lists the groups the entry is a [direct member](#direct-members) of, limited to groups the user can read. The member
DNs of a group are not exported, because the list can name entries the user may not read.

**CSV.** Group DNs in "member of" are separated by `;`. The file is UTF-8 with a byte order mark, and every field is
quoted. Text that starts with `=`, `+`, `-`, `@`, a tab or a line break, after any spaces and double quotes, gets an
apostrophe right before that character so that spreadsheets show it as text. This applies in every column, at the start
of a cell and after a `;` or a line break inside it: a spreadsheet whose list separator is `;` (Excel in a German
locale) may split the file at every `;` and line break, inside quotes too, so text after either can become a cell of its
own. A comma is left alone, because a spreadsheet that splits at commas keeps a quoted field whole; `50,-` and a DN with
an escaped comma stay exact. The cost: a value or DN that holds a `;` or a line break followed by such a character
(`cn=a\;=b,...`) is exported with the apostrophe and no longer matches the directory character for character.

**JSON.** An array with one object per entry, in list order, with the chosen column keys. `memberOf` is an array,
`enabled` is true or false, `lastLogon` is RFC 3339 or null, `memberCount` is a number; the other values are strings.
Values are not changed for spreadsheets: there is no CSV apostrophe.

**LDIF.** One content record per entry (RFC 2849) with the `dn` and the chosen columns that are directory attributes,
under their LDAP names; empty values are left out. The DN and the name (`cn`) are always there, chosen or not, so that
every record has an attribute; an entry without even a name gets no record, and "Export selected" says how many were
left out that way. A value that is not plain printable ASCII, or that starts with a space, `:` or `<`, or ends with a
space, is written base64-encoded (`attribute:: ...`), the DN included. The username and account name (no single
attribute on every server) and the derived columns (enabled, last logon, member count) are not in the file. It is a
report for tools that read LDIF, not a copy of the entries: it holds no `objectClass` and no group members, so `ldapadd`
cannot recreate the entries from it.

Each export writes one log line at info level with the format, the chosen column keys, the user's DN, the list type, the
row count, the number of left-out entries and the names of the filters used. It records no filter values and no exported
data.

### Compare Two Users

Every signed-in user can compare two users side by side, also in read-only mode and with the export turned off. The page
is `/compare?type=user&a=<DN>&b=<DN>`, with the two DNs URL-encoded. There are two ways to reach it:

- On a user's page, **Compare with…** opens a choice of the second user.
- On the users list, tick exactly two rows and choose **Compare** in the selection bar. The link shows only while two
  rows are ticked. The selection bar needs write access or the export (see [Export](#export)); with read-only mode and
  `DISABLE_EXPORT=true` together, the list has no row selection and **Compare with…** is the way in.

The page has two parts:

- **Attributes** is a table with one row per attribute: name, username, display name, email, title, department,
  description, enabled and last logon, the columns the user export offers. Each row says "Same" or "Different" in text.
  **Show differences only** hides the rows whose values are equal; the choice is kept in the address as `diff=1`. An
  attribute without a value, or one the signed-in user may not read, reads "not set or not visible": the directory does
  not tell the two apart, so two such values count as equal.
- **Direct group memberships visible to you** is three lists: the groups only the first user is in, the groups both are
  in, and the groups only the second user is in. A group counts when the user's `memberOf` value or the group's member
  list names the user, the same rule as the "Member of" export column. Only groups the signed-in user may read are
  listed. Nested groups are not followed, so the lists show neither inherited memberships nor effective permissions:
  two users can differ in permissions without differing here, and the other way round.

Like every page, the comparison reads the signed-in user's own directory view. A DN that view does not hold, because the
entry does not exist or the user may not read it, gets the same "Page not found" answer, so the page cannot be used to
find out whether an entry exists. Any `type` other than `user` is refused with HTTP 400 before any lookup, because
groups and computers cannot be compared. Naming the same user twice is refused with HTTP 400 after both users were
found. The page changes nothing in the directory.

### LDAP Server URI Format

The LDAP server must be specified as a complete URI:

```bash
# Standard LDAP (unencrypted, port 389)
LDAP_SERVER=ldap://ldap.example.com:389

# Secure LDAP (encrypted, port 636) - Required for Active Directory
LDAP_SERVER=ldaps://dc1.example.com:636

# Alternative secure port
LDAP_SERVER=ldaps://directory.company.org:3269
```

### Base DN Examples

The Base DN defines the root of your directory search scope:

```bash
# Standard domain
LDAP_BASE_DN=DC=example,DC=com

# Organizational unit scope
LDAP_BASE_DN=OU=Users,DC=company,DC=org

# Multi-level domain
LDAP_BASE_DN=DC=subdomain,DC=example,DC=com
```

## Optional Configuration

### Directory Type Settings

| Setting          | Environment Variable | CLI Flag             | Default | Description                                              |
| ---------------- | -------------------- | -------------------- | ------- | -------------------------------------------------------- |
| Active Directory | `LDAP_IS_AD`         | `--active-directory` | `false` | Enable Active Directory specific features and attributes |

**Active Directory Notes:**

- Must use `ldaps://` (secure LDAP) for connections
- Enables AD-specific user attributes (sAMAccountName, userPrincipalName, etc.)
- Optimizes group membership queries for AD schema

### Session Management

| Setting          | Environment Variable | CLI Flag             | Default    | Description                      |
| ---------------- | -------------------- | -------------------- | ---------- | -------------------------------- |
| Persist Sessions | `PERSIST_SESSIONS`   | `--persist-sessions` | `false`    | Store sessions in BBolt database |
| Session Path     | `SESSION_PATH`       | `--session-path`     | `db.bbolt` | Path to session database file    |
| Session Duration | `SESSION_DURATION`   | `--session-duration` | `30m`      | Session timeout duration         |

#### Session Duration Format

Use Go duration syntax:

```bash
# Minutes
SESSION_DURATION=30m

# Hours
SESSION_DURATION=2h

# Mixed units
SESSION_DURATION=1h30m

# Days (as hours)
SESSION_DURATION=24h
```

#### Session Storage Options

##### Memory Storage (Default)

- Fast performance
- No persistent storage
- Sessions lost on application restart
- Suitable for development and testing

##### BBolt Database Storage

- Persistent across restarts
- Slightly slower performance
- Requires disk space and file permissions
- Recommended for production

### Logging Configuration

| Setting   | Environment Variable | CLI Flag      | Default | Description             |
| --------- | -------------------- | ------------- | ------- | ----------------------- |
| Log Level | `LOG_LEVEL`          | `--log-level` | `info`  | Logging verbosity level |

**Valid log levels** (in order of verbosity):

- `trace` - Extremely detailed debugging
- `debug` - Detailed debugging information
- `info` - General informational messages
- `warn` - Warning messages
- `error` - Error messages only
- `fatal` - Fatal errors only
- `panic` - Panic level messages

### Server Configuration

| Setting        | Environment Variable | CLI Flag   | Default | Description                    |
| -------------- | -------------------- | ---------- | ------- | ------------------------------ |
| Listen Address | `LISTEN_ADDR`        | `--listen` | `:3000` | Server listen address and port |

### Appearance

| Setting  | Environment Variable | CLI Flag     | Default   | Description                              |
| -------- | -------------------- | ------------ | --------- | ---------------------------------------- |
| UI brand | `UI_BRAND`           | `--ui-brand` | `default` | Look of the web UI: `default` or `lufox` |

- `default` is the stock look, with the login mascot.
- `lufox` is the Lufox Digital preset: Lufox colour tokens for light and dark mode, Manrope for headings and IBM Plex
  Sans for text (served from the binary, so the `font-src 'self'` Content Security Policy holds), the Lufox logo in the
  top bar and on the login page, Material Symbols Rounded icons, 4 px corners, no shadows, and a footer with links to
  the Lufox Impressum and Datenschutz pages. Text pairs keep the WCAG AAA contrast of the stock look; the brand blue is
  used for the focus ring and the logo.

The value is case-insensitive. Any other value stops the server at startup with a configuration error for `ui-brand`.
The font and icon sources and their licences are listed in
[`internal/web/static/brand/lufox/SOURCES.md`](../../internal/web/static/brand/lufox/SOURCES.md).

### Directory views

| Setting              | Environment Variable        | CLI Flag                 | Default | Description                                     |
| -------------------- | --------------------------- | ------------------------ | ------- | ----------------------------------------------- |
| Directory views file | `LDAP_DIRECTORY_VIEWS_FILE` | `--directory-views-file` | empty   | YAML file: navigation entries, attribute labels |

Without the setting there are no navigation entries and no attribute labels. The file format is described in the
[directory browser guide](directory-browser.md#navigation-entries) and
[Attribute labels](directory-browser.md#attribute-labels). A file that does not pass the checks stops the server at
startup, with a message that names the entry and the field.

## Configuration Examples

### Standard LDAP Server

For traditional LDAP servers like OpenLDAP:

```bash
# .env.local
LDAP_SERVER=ldap://openldap.company.local:389
LDAP_BASE_DN=DC=company,DC=local
LDAP_READONLY_USER=cn=readonly,dc=company,dc=local
LDAP_READONLY_PASSWORD=readonly_password
LDAP_IS_AD=false

# Optional settings
LOG_LEVEL=info
PERSIST_SESSIONS=true
SESSION_DURATION=1h
```

### Active Directory Domain Controller

For Microsoft Active Directory:

```bash
# .env.local
LDAP_SERVER=ldaps://dc1.ad.example.com:636
LDAP_BASE_DN=DC=ad,DC=example,DC=com
LDAP_READONLY_USER=readonly@ad.example.com
LDAP_READONLY_PASSWORD=Complex_Password123!
LDAP_IS_AD=true

# Production settings
LOG_LEVEL=warn
PERSIST_SESSIONS=true
SESSION_PATH=/data/sessions.bbolt
SESSION_DURATION=30m
```

### Per-User Credentials (No Service Account)

For Active Directory environments where each user authenticates with their own credentials:

```bash
# .env.local
LDAP_SERVER=ldaps://dc1.ad.example.com:636
LDAP_BASE_DN=DC=ad,DC=example,DC=com
LDAP_IS_AD=true

# No LDAP_READONLY_USER or LDAP_READONLY_PASSWORD
# Users authenticate with their own AD credentials via UPN (user@domain)

LOG_LEVEL=info
PERSIST_SESSIONS=true
SESSION_DURATION=30m
```

### Development Environment

For local development and testing:

```bash
# .env.local
LDAP_SERVER=ldap://localhost:389
LDAP_BASE_DN=DC=dev,DC=local
LDAP_READONLY_USER=cn=admin,dc=dev,dc=local
LDAP_READONLY_PASSWORD=admin
LDAP_IS_AD=false

# Development settings
LOG_LEVEL=debug
PERSIST_SESSIONS=true
SESSION_PATH=dev-session.bbolt
SESSION_DURATION=8h
```

### High-Availability Production

For production deployments with load balancing:

```bash
# .env.local
LDAP_SERVER=ldaps://ldap-cluster.prod.company.com:636
LDAP_BASE_DN=DC=prod,DC=company,DC=com
LDAP_READONLY_USER=svc_ldap_readonly
LDAP_READONLY_PASSWORD=very_secure_password_here
LDAP_IS_AD=true

# Production optimization
LOG_LEVEL=error
PERSIST_SESSIONS=true
# A file of its own for each instance
SESSION_PATH=/persistent/sessions.bbolt
SESSION_DURATION=15m
LISTEN_ADDR=:8080
```

The load balancer has to keep each client on one instance; see
[Load Balanced Deployment](../operations/deployment.md#load-balanced-deployment).

## Docker Configuration

### Environment Variables

```bash
docker run -d \
  -e LDAP_SERVER=ldaps://dc1.example.com:636 \
  -e LDAP_BASE_DN="DC=example,DC=com" \
  -e LDAP_READONLY_USER=readonly \
  -e LDAP_READONLY_PASSWORD=password \
  -e LDAP_IS_AD=true \
  -e LOG_LEVEL=info \
  -e PERSIST_SESSIONS=true \
  -e SESSION_PATH=/data/sessions.bbolt \
  -v /host/data:/data \
  -p 3000:3000 \
  ghcr.io/lufox-digital/ldap-manager
```

### Docker Compose

```yaml
version: "3.8"

services:
  ldap-manager:
    image: ghcr.io/lufox-digital/ldap-manager:latest
    environment:
      LDAP_SERVER: ldaps://dc1.example.com:636
      LDAP_BASE_DN: DC=example,DC=com
      LDAP_READONLY_USER: readonly
      LDAP_READONLY_PASSWORD: password
      LDAP_IS_AD: "true"
      LOG_LEVEL: info
      PERSIST_SESSIONS: "true"
      SESSION_PATH: /data/sessions.bbolt
      SESSION_DURATION: 30m
    volumes:
      - ./data:/data
      - /etc/ssl/certs:/etc/ssl/certs:ro
    ports:
      - "3000:3000"
    restart: unless-stopped
```

### Environment File in Docker

```bash
# Create .env file
cat > .env << EOF
LDAP_SERVER=ldaps://dc1.example.com:636
LDAP_BASE_DN=DC=example,DC=com
LDAP_READONLY_USER=readonly
LDAP_READONLY_PASSWORD=password
LDAP_IS_AD=true
EOF

# Use with Docker
docker run -d --env-file .env -p 3000:3000 ghcr.io/lufox-digital/ldap-manager
```

## Security Configuration

### SSL/TLS for LDAPS

These options shape the TLS connection to an `ldaps://` server. Each one is optional; without them the connection uses
the Go defaults: TLS 1.2 or higher, cipher suites with forward secrecy, verification against the system trust store and
the host name from `LDAP_SERVER`. They have no effect on `ldap://`, and the app logs a warning when one is set there.

| Environment Variable     | CLI Flag              | Default               | Description                                                                |
| ------------------------ | --------------------- | --------------------- | -------------------------------------------------------------------------- |
| `LDAP_TLS_SKIP_VERIFY`   | `--tls-skip-verify`   | `false`               | Skip certificate verification. Development only                            |
| `LDAP_TLS_MIN_VERSION`   | `--tls-min-version`   | `1.2`                 | Minimum TLS version: `1.0`, `1.1`, `1.2` or `1.3`                          |
| `LDAP_TLS_MAX_VERSION`   | `--tls-max-version`   | highest supported     | Maximum TLS version: `1.0`, `1.1`, `1.2` or `1.3`                          |
| `LDAP_TLS_CIPHER_SUITES` | `--tls-cipher-suites` | Go defaults           | Comma-separated TLS 1.0–1.2 cipher suites, by IANA name                    |
| `LDAP_TLS_CA_FILE`       | `--tls-ca-file`       |                       | PEM file whose CA certificates are trusted in addition to the system store |
| `LDAP_TLS_SERVER_NAME`   | `--tls-server-name`   | host of `LDAP_SERVER` | Host name for SNI and certificate verification                             |

Cipher suites use the IANA names that Go uses, for example `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`. The OpenSSL name
`AES256-GCM-SHA384` is `TLS_RSA_WITH_AES_256_GCM_SHA384`. TLS 1.3 suites are not configurable. These settings stop the
app at startup with an error: an unknown name, a minimum version above the maximum, a maximum below `1.2` without a
minimum, cipher suites together with a minimum of `1.3`, and cipher suites of which none supports a TLS version in the
configured range.

Some directory servers, for example older eDirectory installations, offer only cipher suites with static RSA key
exchange. Go does not offer these by default, and the handshake fails with `remote error: tls: handshake failure`. Name
the server's suite explicitly to connect. This works only for a suite that Go implements; the app rejects other
names at startup. Static RSA key exchange has no forward secrecy, so the app logs a warning at
startup; upgrade the server's TLS configuration when you can.

```yaml
services:
  ldap-manager:
    image: ghcr.io/lufox-digital/ldap-manager:latest
    volumes:
      - ./organizational-ca.pem:/certs/ca.pem:ro
    environment:
      LDAP_SERVER: "ldaps://ldap.example.com:636"
      LDAP_BASE_DN: "o=example"
      LDAP_TLS_MIN_VERSION: "1.2"
      LDAP_TLS_MAX_VERSION: "1.2"
      LDAP_TLS_CIPHER_SUITES: "TLS_RSA_WITH_AES_256_GCM_SHA384"
      LDAP_TLS_CA_FILE: "/certs/ca.pem"
      LDAP_TLS_SERVER_NAME: "ldap.example.com"
```

#### Custom Certificate Authority

Set `LDAP_TLS_CA_FILE` to a PEM file with the CA certificate or bundle. The system trust store stays trusted as well.
Alternatively, replace the container's trust store:

```bash
# Mount custom CA certificates; add your other options before the image name
docker run -d \
  -v /path/to/ca-certificates:/etc/ssl/certs:ro \
  ghcr.io/lufox-digital/ldap-manager
```

#### System Certificate Store

Add certificates to the system trust store:

```bash
# Linux
sudo cp ldap-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates

# Then restart LDAP Manager
```

### Service Account Security

**Principle of Least Privilege:**

- Create dedicated service account for LDAP Manager
- Grant only read permissions to necessary directory branches
- Use strong, unique passwords
- Regularly rotate credentials

**Active Directory Example:**

```powershell
# Create service account
New-ADUser -Name "LDAP-Manager-Readonly" -UserPrincipalName "ldap-readonly@domain.com" -AccountPassword (ConvertTo-SecureString "StrongPassword123!" -AsPlainText -Force) -Enabled $true

# Grant read permissions to specific OUs
dsacls "OU=Users,DC=domain,DC=com" /G "LDAP-Manager-Readonly:GR"
dsacls "OU=Groups,DC=domain,DC=com" /G "LDAP-Manager-Readonly:GR"
```

### Session Security

**Cookie Security:**

- HTTP-only cookies (XSS protection)
- SameSite=Strict policy (CSRF protection)
- Secure flag when using HTTPS

**Session Timeout:**

- Balance security vs. usability
- Shorter timeouts for sensitive environments
- Consider user activity patterns

## Performance Configuration

### Connection Pooling

LDAP Manager automatically manages connection pooling. Monitor performance with debug logging:

```bash
LOG_LEVEL=debug
```

### Cache Settings

LDAP directory data is cached automatically with 30-second refresh intervals. This is currently not configurable but
provides optimal balance of performance and data freshness.

### Resource Limits

For Docker deployments, set appropriate resource limits:

```yaml
services:
  ldap-manager:
    # ... other config
    deploy:
      resources:
        limits:
          memory: 512M
          cpus: "0.5"
        reservations:
          memory: 256M
          cpus: "0.25"
```

## Directory Size Limits

LDAP Manager reads the complete list of users, groups and computers below `LDAP_BASE_DN`. It reads them twice: the
service account (`LDAP_READONLY_USER`) fills the background cache, and every signed-in user reads the lists with their
own credentials for the pages they see. LDAP Manager requests each list in pages of 1,000 entries. A directory server can
limit the total of such a search. When a list is larger than that limit, every page behind the sign-in answers
**503 Service Unavailable**, and the log names the cause (lines from a development directory with 603 users, timestamps
and colour codes removed):

```text
ERROR user_list_search_failed operation=FindUsers error="LDAP Result Code 4 \"Size Limit Exceeded\": " duration=5.419697ms
WRN directory read with the user's credentials failed error="reading the directory with the user's credentials failed: LDAP Result Code 4 \"Size Limit Exceeded\": " path=/users userDN=uid=admin,ou=People,dc=example,dc=local
ERR error="reading the directory with the user's credentials failed: LDAP Result Code 4 \"Size Limit Exceeded\": " request_id=-uhTlN1WD6xv40fV82i4f9ZZe6i1LeqolEIMXlt4Td8
```

The error page shows a reference; the `ERR` line with the same `request_id` belongs to that request.

The limit has to allow the full lists for the service account **and for every user who signs in**. An export reads
the same lists, so it never holds more entries than this limit allows; `EXPORT_MAX_ENTRIES` sets a lower cap for
exports alone (see [Export](#export)).

### Active Directory

A domain controller returns at most `MaxPageSize` objects (default 1,000) at once. A larger result needs the
paged results control ([MS-ADTS: LDAP Policies](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3f0137a1-63df-400c-bf97-e1040f055a99)).
LDAP Manager reads its lists with that control, and a domain controller shortens a page to its `MaxPageSize`, so a base
DN with more users, groups or computers than `MaxPageSize` needs no change on the domain controller. LDAP Manager 1.9.1
and earlier do not page these searches and cannot list such a base DN.

### OpenLDAP

OpenLDAP limits every search to 500 entries by default (`olcSizeLimit`). Only the database's `rootdn` is exempt.
Paged searches do not get around it: unless `size.prtotal` is set, the hard limit also caps the total of a paged
search ([slapd-config(5)](https://www.openldap.org/software/man.cgi?query=slapd-config&sektion=5&manpath=OpenLDAP+2.6-Release)).

Lift the limit with `olcLimits` on the database that holds `LDAP_BASE_DN`:

```ldif
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcLimits
olcLimits: users size.soft=unlimited size.hard=unlimited size.prtotal=unlimited
```

- `users` selects every authenticated bind, which covers the service account and every user who signs in. A narrower
  selector works as long as it covers all of them, for example one line with
  `dn.exact="cn=ldap-manager,ou=System,dc=example,dc=com"` for the service account and one with
  `dn.subtree="ou=People,dc=example,dc=com"` for the users.
- `size.prtotal` applies to the total of a paged search, which is how LDAP Manager reads its lists. `size.soft` applies
  to an unpaged search that asks for no limit, which is how LDAP Manager 1.9.1 and earlier read them. `size.hard` caps a
  limit that a client requests, and it is the total of a paged search when `size.prtotal` is not set. A number instead of
  `unlimited` works too; it has to be at least the size of the largest list.
- Do not set `size.pr` below 1000. LDAP Manager asks for 1,000 entries per page, and OpenLDAP refuses a search that asks
  for a larger page than `size.pr` allows. If you set `size.pr`, a number for `size.prtotal` has to be at least 1000 too,
  because OpenLDAP lowers `size.pr` to `size.prtotal`.
- The database index (`{1}mdb` above) differs between installations. Look it up with your `cn=config` admin bind:
  `ldapsearch -x -H ldap://ldap.example.com -D cn=admin,cn=config -W -b cn=config "(olcSuffix=*)" olcSuffix`.
- If the database already has `olcLimits` values, add the line to them instead of replacing them.

Check the result with the service account's bind and with a user's bind. The search has to list every entry and must not
end with `Size limit exceeded (4)`:

```bash
ldapsearch -x -H ldap://ldap.example.com -D "$LDAP_READONLY_USER" -W -b "$LDAP_BASE_DN" \
  -E pr=1000/noprompt "(objectClass=inetOrgPerson)" dn
```

The development stack in `compose.yml` applies this limit in `dev/setup-acl.sh`.

## Configuration Validation

LDAP Manager validates configuration on startup and provides clear error messages:

### Common Validation Errors

```bash
# Missing required settings
FATAL the option --ldap-server is required
FATAL the option --base-dn is required

# Invalid format
FATAL could not parse log level: invalid level "verbose"
FATAL invalid LDAP server URI: must start with ldap:// or ldaps://

# Duration parsing errors
FATAL could not parse environment variable "SESSION_DURATION" (containing "30minutes") as duration
```

### Testing Configuration

```bash
# Test configuration without starting server
./ldap-manager --help

# Start with debug logging to verify settings
LOG_LEVEL=debug ./ldap-manager

# Test LDAP connectivity
ldapsearch -H ldaps://dc1.example.com:636 -D readonly -w password -b "DC=example,DC=com" "(objectClass=*)" dn
```

## Troubleshooting

### LDAP Connection Issues

**Cannot connect to LDAP server:**

```bash
# Test network connectivity
telnet dc1.example.com 636

# Test LDAPS certificate
openssl s_client -connect dc1.example.com:636 -showcerts

# Verify credentials
ldapsearch -H ldaps://dc1.example.com:636 -D readonly -w password -b "DC=example,DC=com" -s base
```

**Certificate verification failed:**

- Add server certificate to system trust store
- Use appropriate certificate volume mounts in Docker
- Verify certificate chain is complete

### Authentication Problems

**"Invalid username or password" with the right password:**

- When two entries below the base DN have the same user name, nobody can sign in with it. The page does not say so; the
  log has `several entries have this user name` as an error

**"The sign-in is not available at the moment":**

- The directory did not answer or was busy, or it refused the service account (`LDAP_READONLY_USER`). The log names the
  cause with the message `sign-in not available`
- The attempt does not count for the login rate limiter, unless the directory has refused the username or the password
  before it stopped answering
- While the service account does not work, no password is checked. This also keeps out accounts without a user entry,
  such as `cn=admin`, which otherwise sign in with a direct bind below the base DN
- After a change of the service account's password, restart LDAP Manager with the new one

**Invalid credentials:**

- Test readonly user credentials with ldapsearch
- Verify user format (DN vs. UPN for Active Directory)
- Check account is not locked or expired

**Permission denied:**

- Verify service account has read access to Base DN
- Check organizational unit permissions
- Ensure account can read user/group attributes

### Session Issues

**Sessions not persisting:**

- Verify `PERSIST_SESSIONS=true` is set
- Check session file path permissions
- Monitor disk space for session storage

**Session timeout too short/long:**

- Adjust `SESSION_DURATION` value
- Use appropriate Go duration format
- Consider user workflow requirements

### Performance Issues

**Slow LDAP queries:**

- Enable debug logging to identify slow operations
- Check LDAP server performance and indexing
- Consider using LDAP replica for read operations
- Monitor network latency to LDAP server

**High memory usage:**

- Monitor session count and storage
- Check for connection leaks in debug logs
- Consider shorter session timeouts
- Use resource limits in Docker

## Environment-Specific Configurations

### Development

```bash
# .env.local - Development
LDAP_SERVER=ldap://localhost:389
LDAP_BASE_DN=DC=dev,DC=local
LDAP_READONLY_USER=cn=admin,dc=dev,dc=local
LDAP_READONLY_PASSWORD=admin
LOG_LEVEL=debug
SESSION_DURATION=8h
```

### Staging

```bash
# .env.local - Staging
LDAP_SERVER=ldaps://ldap-staging.company.com:636
LDAP_BASE_DN=DC=staging,DC=company,DC=com
LDAP_READONLY_USER=readonly@staging.company.com
LDAP_READONLY_PASSWORD=${STAGING_LDAP_PASSWORD}
LDAP_IS_AD=true
LOG_LEVEL=info
PERSIST_SESSIONS=true
SESSION_DURATION=1h
```

### Production

```bash
# .env.local - Production
LDAP_SERVER=ldaps://ldap.company.com:636
LDAP_BASE_DN=DC=company,DC=com
LDAP_READONLY_USER=svc_ldap_readonly@company.com
LDAP_READONLY_PASSWORD=${PROD_LDAP_PASSWORD}
LDAP_IS_AD=true
LOG_LEVEL=warn
PERSIST_SESSIONS=true
SESSION_PATH=/data/sessions.bbolt
SESSION_DURATION=30m
LISTEN_ADDR=:8080
```

For advanced deployment scenarios, see the [Deployment Guide](../operations/deployment.md).
