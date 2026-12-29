# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

---

## [v1.11.3] - 2026-12-29

### Changed

- **simple-ldap-go v1.23.2 → [v1.23.3](https://github.com/lufox-digital/simple-ldap-go/releases/tag/v1.23.3)**
  ([#874](https://github.com/lufox-digital/ldap-manager/pull/874)). A start with a wrong password of the service account
  sends one refused login instead of two.

### Fixed

- **The readiness check recovers after a failed refresh**
  ([#874](https://github.com/lufox-digital/ldap-manager/pull/874)). `GET /health/ready` answered 503 until a
  restart, and `GET /health` could stay at 503 as well. A complete refresh is enough now, also after a warm-up that
  failed at the start.
- **Sign-ins no longer repeat the login of a refused service account**
  ([#874](https://github.com/lufox-digital/ldap-manager/pull/874)). With `LDAP_ALLOWED_USERS` or
  `LDAP_ALLOWED_GROUPS`, the check of each open session repeated it too. One request per minute now tests the login, and
  the others get the same answer as before, without a login.
- **`GET /health` no longer says "healthy" while the directory refuses the service account**
  ([#874](https://github.com/lufox-digital/ldap-manager/pull/874)). It says "degraded", or "unhealthy" after failed
  refreshes.

### Internal

- The API reference shows the real answers of the health addresses
  ([#874](https://github.com/lufox-digital/ldap-manager/pull/874)).

---

## [v1.11.2] - 2026-12-28

### Upgrade notes

- **Check for a `.env` file in the working directory before you upgrade**
  ([#866](https://github.com/lufox-digital/ldap-manager/pull/866)). Earlier versions ignored `.env` when there was no
  `.env.local` beside it. It now takes effect for every setting that neither the environment, a flag nor `.env.local`
  sets. Read both sign-in lists in such a file. `LDAP_ALLOWED_USERS` restricts the sign-in when no list was set before.
  Beside an existing `LDAP_ALLOWED_GROUPS` it admits more people, because one of the two lists is enough.
- **A broken `.env` or `.env.local` stops the start**
  ([#866](https://github.com/lufox-digital/ldap-manager/pull/866)). This applies to a file that cannot be read, a syntax
  error and a link to a missing file. Before, the application logged a warning and could start without the settings of both
  files. Correct or remove the file. A file that does not exist is still skipped.

### Changed

- **simple-ldap-go v1.23.1 → [v1.23.2](https://github.com/lufox-digital/simple-ldap-go/releases/tag/v1.23.2)**, and
  `golang.org/x/crypto` v0.61.0 → v0.62.0 ([#869](https://github.com/lufox-digital/ldap-manager/pull/869)).

### Fixed

- **A refused login of the service account is not repeated by the cache refresh**
  ([#872](https://github.com/lufox-digital/ldap-manager/pull/872)). The refresh sent the login up to nine times
  every 30 seconds, so the directory could lock the account. It now sends it once and pauses. It goes on after a sign-in
  that found the service account working, or after 30 minutes. The pages tell signed-in users about the refused login
  and from when the administrator rights are.
- **`.env` is read also when there is no `.env.local`** ([#866](https://github.com/lufox-digital/ldap-manager/pull/866)).
  A sign-in restriction that was only in `.env` did not apply.
- **The connection pool of the service account opens lost connections again**, up to `LDAP_POOL_MIN_CONNECTIONS`, and
  sends no further login for that after a refusal. After an outage of the directory, a request gets the place of a
  connection that the pool opens in the background after 3 seconds, or later when the directory is always slow.

### Internal

- The nginx example no longer takes an instance out of the load balancer because the directory refused single requests
  ([#866](https://github.com/lufox-digital/ldap-manager/pull/866)).

---

## [v1.11.1] - 2026-12-26

### Upgrade notes

- **Give each instance a session file of its own**
  ([#864](https://github.com/lufox-digital/ldap-manager/pull/864)). With `PERSIST_SESSIONS=true` an instance locks its
  session file while it runs, and a second instance on the same file waits for the lock and does not start. The
  Kubernetes and Compose examples of earlier versions put several instances on one file, which never worked. The
  application behaves as before; the examples are corrected. If you followed them:
  - Use one volume per instance, and a load balancer that keeps each client on one instance. The sessions are not
    shared, so users sign in again when they reach another instance. See
    [Load Balanced Deployment](docs/operations/deployment.md#load-balanced-deployment).
  - Pinned items and saved searches are in the file beside the session file with `.pinned` at the end of its name,
    unless `PINNED_PATH` names another. Let one instance keep the old volume, or its pinned items and saved searches
    are missing. To have them on every instance, copy this file into each volume while that instance and the one that
    used the file are stopped. After that, each instance keeps its own copy.
  - Before you apply the new Kubernetes example with its StatefulSet, delete an old Deployment with the same labels. See
    [Kubernetes Deployment](docs/user-guide/implementation-examples.md#kubernetes-deployment).
- **A Kubernetes Deployment with one replica and a session file on a volume needs `strategy: Recreate`**
  ([#864](https://github.com/lufox-digital/ldap-manager/pull/864)). With the default rolling update, the new pod waits
  for the file that the old pod still holds, and the old pod stays until the new one is ready.

### Changed

- **simple-ldap-go v1.23.0 → [v1.23.1](https://github.com/lufox-digital/simple-ldap-go/releases/tag/v1.23.1)**, Fiber
  v3.7.0 → v3.8.0 ([#809](https://github.com/lufox-digital/ldap-manager/pull/809)) and its storage modules for sessions
  ([#862](https://github.com/lufox-digital/ldap-manager/pull/862),
  [#863](https://github.com/lufox-digital/ldap-manager/pull/863)).

### Fixed

- **The sign-in form waits for the animation at most 1.5 seconds**, plus the time for a frame that is being drawn
  ([#860](https://github.com/lufox-digital/ldap-manager/pull/860)). It waited up to about four seconds on a machine
  without a graphics card.
- **The limit of directory searches counts an account once when its name is typed with extra spaces**
  ([#864](https://github.com/lufox-digital/ldap-manager/pull/864)). This concerns accounts that sign in with a direct
  bind, such as `cn=admin`: a name with a space before or after it had a limit of its own. Each instance still counts
  for itself.
- **With a service account, stopping LDAP Manager no longer waits for the check of an idle LDAP connection.** When the
  directory did not answer, that could take 5 seconds. Requests that still run have up to 30 seconds to finish, as
  before.
- **A connection of the service account that the directory has stopped reading holds up the others for at most 100 ms**
  when it is closed. It can take longer when the directory has closed its side of the connection during the write.

### Internal

- The documentation says that the limits of failed sign-ins, directory searches and guest requests count per instance: N
  instances allow up to N times as many when a client reaches all of them. The load balancer examples keep a client
  address on one instance ([#864](https://github.com/lufox-digital/ldap-manager/pull/864)).
- The help of `--admin-group` names both options of the service account
  ([#864](https://github.com/lufox-digital/ldap-manager/pull/864)).
- The end-to-end tests sign in without the animation, except those that test the sign-in
  ([#861](https://github.com/lufox-digital/ldap-manager/pull/861)).

---

## [v1.11.0] - 2026-12-24

### Upgrade notes

- **Behind a reverse proxy, check `TRUSTED_PROXIES` before the upgrade**
  ([#856](https://github.com/lufox-digital/ldap-manager/pull/856)). The limit of failed sign-ins counts the last address
  in `X-Forwarded-For` that is not in this list. Name every proxy between the clients and LDAP Manager: clients behind a
  missing one share one count. Name no client address: the default holds `172.16.0.0/12`, which some networks use for
  clients. Every proxy has to write `X-Forwarded-For`, without a port. See
  [Production setup](README.md#production-setup).
- **`GET /login?username=…&password=…` no longer signs in**
  ([#856](https://github.com/lufox-digital/ldap-manager/pull/856)). Scripts send the form with its CSRF token, as the
  [API reference](docs/user-guide/api.md#authentication-api) shows.
- **Failed sign-ins are limited per user name and per address**
  ([#856](https://github.com/lufox-digital/ldap-manager/pull/856)). Five failed attempts with one user name from one
  address block that name there, and 20 with any names block the address, each for 15 minutes. Before, five from one
  address blocked the address. Attempts whose check still runs count, and all IPv6 clients of one `/64` share one count.
  The limits have no setting.
- **Do not run instances of this version beside older ones while you upgrade**
  ([#850](https://github.com/lufox-digital/ldap-manager/pull/850)). Older instances do not know the new addresses of the
  static files, so pages can appear without style and scripts. Stop all old instances first. Remove a proxy rule that
  sets cache headers for `/static/`: it overrides those of the application. See
  [Upgrading several instances](docs/operations/deployment.md#upgrading-several-instances).
- **A sign-in answers with status 503 when the directory gives no answer**
  ([#858](https://github.com/lufox-digital/ldap-manager/pull/858)). Monitoring that expects 200 for every failed
  sign-in needs a change.

### Security

- **The limit of failed sign-ins holds for each client**
  ([#856](https://github.com/lufox-digital/ldap-manager/pull/856)). In v1.1.0 to v1.10.0 one client could try more
  passwords than the limit allows, with and without a proxy, and behind a proxy the log could name a wrong client
  address.
- **User name and password are read from the sign-in form only**
  ([#856](https://github.com/lufox-digital/ldap-manager/pull/856)). Up to v1.10.0 the page also took them from its
  address. Passwords could end up in logs and in the browser history, and from v1.1.0 on others could use up the
  attempts of an address, so that nobody could sign in from there for 15 minutes.
- **The directory browser never shows the values of `ipatokenOTPkey` and `krbMKey`**
  ([#845](https://github.com/lufox-digital/ldap-manager/pull/845)). In v1.10.0 a user saw them if the directory lets
  that user read these keys.
- **The admin check cannot be answered from overwritten memory**
  ([#854](https://github.com/lufox-digital/ldap-manager/pull/854)). In v1.5.0 to v1.10.0 it could give a wrong answer
  for up to 30 seconds after a group membership was added in the application, because the cache kept memory that the
  next request overwrites. In v1.10.0 this also held for the check of `LDAP_UNLOCK_GROUP`.
- **v1.2.0 to v1.6.0 could accept a wrong password** when the name of the directory server contains certain words, for
  example `localhost`. v1.7.0 and later are not affected. Upgrade if you use one of these versions.

### Added

- **Sign-in only for chosen users and groups**, with `LDAP_ALLOWED_USERS` and `LDAP_ALLOWED_GROUPS`
  ([#842](https://github.com/lufox-digital/ldap-manager/pull/842), requested in
  [#758](https://github.com/lufox-digital/ldap-manager/issues/758) by [@NoJokeFNA](https://github.com/NoJokeFNA)). Both
  are empty by default, which admits every user of the directory. The restriction is checked at the sign-in and during
  the session. See [Restricting who may sign in](docs/user-guide/configuration.md#restricting-who-may-sign-in).
- **Anonymous browsing** of a chosen part of the directory, with `LDAP_ANONYMOUS_BROWSING`, `LDAP_ANONYMOUS_BASE_DN` and
  `LDAP_ANONYMOUS_ATTRIBUTES` ([#845](https://github.com/lufox-digital/ldap-manager/pull/845), requested in
  [#774](https://github.com/lufox-digital/ldap-manager/issues/774) by [@NoJokeFNA](https://github.com/NoJokeFNA)). It is
  off by default and reads with an anonymous bind of its own, never with the service account. Together with a sign-in
  restriction it needs `LDAP_ANONYMOUS_WITH_LOGIN_RESTRICTION`. See
  [Anonymous browsing](docs/user-guide/configuration.md#anonymous-browsing).
- **A limit for the requests to the guest pages of anonymous browsing**: 120 at once from one client address, then one
  every half second. Above that the answer is 429 with `Retry-After`
  ([#857](https://github.com/lufox-digital/ldap-manager/pull/857),
  [#846](https://github.com/lufox-digital/ldap-manager/issues/846)). Behind a proxy, `TRUSTED_PROXIES` has to name every
  proxy, or all visitors behind a missing one share one limit.
- **A limit for searches in the directory browser**: each user may run five in quick succession, then one every 5
  seconds. A search ends when the browser no longer waits for it. When LDAP
  Manager runs on Windows, it goes on to its time limit
  ([#849](https://github.com/lufox-digital/ldap-manager/pull/849)).

### Changed

- **Static files have a content hash in their address**, so a browser loads those of a new release at once
  ([#850](https://github.com/lufox-digital/ldap-manager/pull/850)).
- **One rule for direct group members on every page**: the member list of the group names the entry, or the `memberOf`
  of the entry names the group. Lists, counts, filters, exports and the graph agree
  ([#851](https://github.com/lufox-digital/ldap-manager/pull/851)).
- **simple-ldap-go v1.22.2 → v1.23.0** ([#858](https://github.com/lufox-digital/ldap-manager/pull/858)).

### Fixed

- **An outage of the directory no longer reads as a wrong password**
  ([#858](https://github.com/lufox-digital/ldap-manager/pull/858),
  [#852](https://github.com/lufox-digital/ldap-manager/issues/852)). The sign-in says that it is not available, with
  status 503, and the attempt counts only if the directory has refused the user name or the password before. The password
  check ends after 30 seconds, also when the directory goes silent.
- **Many sign-ins at the same moment no longer wait for each other.** More than about ten could fail, also with the
  right password ([#858](https://github.com/lufox-digital/ldap-manager/pull/858)).
- **The user page and the password expiry report show the same expiry on OpenLDAP**
  ([#858](https://github.com/lufox-digital/ldap-manager/pull/858),
  [#838](https://github.com/lufox-digital/ldap-manager/issues/838)). A policy that the user may not read is "Unknown"
  on both; the report showed "Never". The report also says how many accounts have no known expiry.
- **"Locked" is "Unknown" when the idle limit of an OpenLDAP account cannot be checked**
  ([#858](https://github.com/lufox-digital/ldap-manager/pull/858),
  [#836](https://github.com/lufox-digital/ldap-manager/issues/836)). It read "No" when the user may not read the times
  or the limit.
- **The server refuses a group membership that makes a group a member of itself**, directly or through other groups
  ([#843](https://github.com/lufox-digital/ldap-manager/pull/843),
  [#768](https://github.com/lufox-digital/ldap-manager/issues/768)).
- **A computer removed from a group loses the group in the lists at once**, and a failed bulk removal says so
  ([#851](https://github.com/lufox-digital/ldap-manager/pull/851)).
- **A directory view stays usable when the first entry cannot be read in full**, and a search at the size limit of the
  server lists what was found until then ([#858](https://github.com/lufox-digital/ldap-manager/pull/858)).
- **The password expiry page fits narrow screens**
  ([#858](https://github.com/lufox-digital/ldap-manager/pull/858)).

### Internal

- The documentation says that the admin check needs the service account
  ([#848](https://github.com/lufox-digital/ldap-manager/pull/848)), describes the LDAP connections as they are
  ([#847](https://github.com/lufox-digital/ldap-manager/pull/847)) and has no links to missing files
  ([#855](https://github.com/lufox-digital/ldap-manager/pull/855)).
- CI checks the cognitive complexity of changed functions
  ([#844](https://github.com/lufox-digital/ldap-manager/pull/844)).

---

## [v1.10.0] - 2026-12-22

### Security

- **The binaries and the container image are built with Go 1.27.5 and golang.org/x/net 0.65.0**
  ([#781](https://github.com/lufox-digital/ldap-manager/pull/781),
  [#806](https://github.com/lufox-digital/ldap-manager/pull/806)). govulncheck reported six vulnerabilities for the code
  with the versions of v1.9.1: GO-2026-7037 (CVE-2026-97048), GO-2026-7038 (CVE-2026-97050), GO-2026-7039
  (CVE-2026-97049), GO-2026-7049 (CVE-2026-97053), GO-2026-7051 (CVE-2026-97044) and GO-2026-7052 (CVE-2026-97047). Five
  of them allow excessive CPU or memory use, GO-2026-7049 concerns HTTP clients behind an HTTPS proxy.
- **More users can pass the admin check: a user whom the `LDAP_ADMIN_GROUP` group lists in its own `member` attribute is
  an admin now** ([#783](https://github.com/lufox-digital/ldap-manager/pull/783)). Before, only the user's `memberOf`
  counted, so on an OpenLDAP server without the memberof overlay no member of the group could open the password-expiry
  overview. The roster still reads with the admin's own bind. Check the member list of that group before the upgrade.
- **A session whose password the directory rejected cannot bind again when the session store fails to delete it**
  ([#815](https://github.com/lufox-digital/ldap-manager/pull/815)). The application notes the rejection and refuses
  every later request of that session until the server restarts.

### Added

- **A read-only directory browser** at `/directory` ([#820](https://github.com/lufox-digital/ldap-manager/pull/820),
  requested in [#753](https://github.com/lufox-digital/ldap-manager/issues/753) by
  [@NoJokeFNA](https://github.com/NoJokeFNA)). It shows the tree below `LDAP_BASE_DN` and every attribute of the chosen
  entry that the signed-in user's own bind may read, operational attributes included. Password, LAPS, BitLocker and
  other secret attributes never show their value. Every signed-in user sees the page, and there is no setting that turns
  it off. It can search below an entry ([#821](https://github.com/lufox-digital/ldap-manager/pull/821)), save up to 25
  searches per user in the file of the pinned items ([#822](https://github.com/lufox-digital/ldap-manager/pull/822)),
  copy the DN and text values ([#823](https://github.com/lufox-digital/ldap-manager/pull/823)) and sort and filter the
  attributes ([#825](https://github.com/lufox-digital/ldap-manager/pull/825)). It was tested against OpenLDAP, not
  against Active Directory. See the [directory browser guide](docs/user-guide/directory-browser.md).
- **Navigation entries and attribute labels from a YAML file**, named by `LDAP_DIRECTORY_VIEWS_FILE` or
  `--directory-views-file` ([#824](https://github.com/lufox-digital/ldap-manager/pull/824),
  [#825](https://github.com/lufox-digital/ldap-manager/pull/825)). Each entry opens a table of up to 200 entries that
  match an LDAP filter below a base DN. The file is read at startup, and an invalid file stops the start with a message
  that names the entry and the field.
- **Export of the users, groups and computers lists as CSV, JSON or LDIF**, for the filtered list or for selected rows,
  with a choice of columns ([#811](https://github.com/lufox-digital/ldap-manager/pull/811),
  [#812](https://github.com/lufox-digital/ldap-manager/pull/812),
  [#813](https://github.com/lufox-digital/ldap-manager/pull/813), requested in
  [#755](https://github.com/lufox-digital/ldap-manager/issues/755) by [@NoJokeFNA](https://github.com/NoJokeFNA)). An
  export holds only what the signed-in user may read. The export is on by default: `DISABLE_EXPORT=true` turns it off,
  and `EXPORT_MAX_ENTRIES` refuses exports of more entries. Each export writes a log line without entry values; it needs
  the log level `info` (the default) or lower.
- **An "Account security" section on the user page** ([#815](https://github.com/lufox-digital/ldap-manager/pull/815),
  [#835](https://github.com/lufox-digital/ldap-manager/pull/835), requested in
  [#756](https://github.com/lufox-digital/ldap-manager/issues/756) by [@NoJokeFNA](https://github.com/NoJokeFNA)): lock
  state, failed sign-ins, last password change, required password change and password expiry, read live with the
  signed-in user's own bind. It supports Active Directory and OpenLDAP with the ppolicy overlay; a value that cannot be
  read shows "Unknown". See the [account security guide](docs/user-guide/account-security.md).
- **Unlocking a locked account from the user page** ([#817](https://github.com/lufox-digital/ldap-manager/pull/817),
  [#835](https://github.com/lufox-digital/ldap-manager/pull/835), requested in
  [#756](https://github.com/lufox-digital/ldap-manager/issues/756) by [@NoJokeFNA](https://github.com/NoJokeFNA)). The
  unlock runs with the signed-in user's own bind and never with the service account, so the directory decides who may do
  it. `LDAP_UNLOCK_GROUP` or `--unlock-group` limits it to the members of a group; it needs the service account
  (`LDAP_READONLY_USER`), and without one every unlock is refused while the group is set. Only an administrator can
  unlock a privileged account: one with `adminCount=1` on Active Directory, or a member of `LDAP_ADMIN_GROUP`. On
  OpenLDAP this protection needs `LDAP_ADMIN_GROUP`. On Active Directory it misses an `adminCount` that the signed-in
  user may not read; the [account security guide](docs/user-guide/account-security.md#unlocking-a-locked-account)
  describes this limit. Every request is logged with `event=account_unlock`; successful unlocks need the log level
  `info` (the default) or lower. Read-only mode turns the unlock off.
- **Comparison of two users** at `/compare`: attributes and direct group memberships side by side, with a switch that
  shows only the differences ([#814](https://github.com/lufox-digital/ldap-manager/pull/814), requested in
  [#754](https://github.com/lufox-digital/ldap-manager/issues/754) by [@NoJokeFNA](https://github.com/NoJokeFNA)).
- **Global read-only mode**: `LDAP_READ_ONLY_MODE=true` or `--read-only-mode` hides the write controls and answers every
  LDAP write route with 403, whatever the user may write in the directory
  ([#773](https://github.com/lufox-digital/ldap-manager/pull/773) by [@NoJokeFNA](https://github.com/NoJokeFNA),
  [#751](https://github.com/lufox-digital/ldap-manager/issues/751)). The default is `false`.
- **All group memberships on the user page**: the list expands beyond the first 20 groups and can be filtered by name
  ([#763](https://github.com/lufox-digital/ldap-manager/pull/763) by [@NoJokeFNA](https://github.com/NoJokeFNA),
  [#752](https://github.com/lufox-digital/ldap-manager/issues/752)).
- **`UI_BRAND=lufox` or `--ui-brand lufox`** switches the web UI to the Lufox colours, fonts, logo and legal footer
  ([#779](https://github.com/lufox-digital/ldap-manager/pull/779)). The default look stays.

### Changed

- **The container image is `ghcr.io/lufox-digital/ldap-manager`.** The documentation of v1.9.1 named
  `ghcr.io/netresearch/ldap-manager`, which gets no new versions: its `latest` is 1.9.0, without the security fix of
  v1.9.1 ([GHSA-7g54-p9f7-pr2c](https://github.com/lufox-digital/ldap-manager/security/advisories/GHSA-7g54-p9f7-pr2c)).
  Change the image name in your deployment. The documentation names the new image now
  ([#778](https://github.com/lufox-digital/ldap-manager/pull/778)).
- **The user, group and computer lists are read page by page, 1,000 entries per page**
  ([#808](https://github.com/lufox-digital/ldap-manager/pull/808),
  [#837](https://github.com/lufox-digital/ldap-manager/pull/837)). An Active Directory base DN with more than
  `MaxPageSize` (default 1,000) users, groups or computers works now; before, every page behind the sign-in answered
  503. OpenLDAP still limits the total of a paged search, and it refuses the search when `size.pr` is below 1000. See
  [Directory Size Limits](docs/user-guide/configuration.md#directory-size-limits), written in
  [#804](https://github.com/lufox-digital/ldap-manager/pull/804).
- **simple-ldap-go v1.18.1 → v1.22.2** ([#808](https://github.com/lufox-digital/ldap-manager/pull/808),
  [#815](https://github.com/lufox-digital/ldap-manager/pull/815),
  [#835](https://github.com/lufox-digital/ldap-manager/pull/835)). Active Directory groups with more than 1,500 members
  and entries in more than 1,500 groups have complete lists now; before, these lists were empty. If reading such a list
  fails, the pages behind the sign-in answer 503.
- **Bulk disable is offered only on Active Directory.** On other directories the action is gone from the selection bar,
  and a direct request answers 403 instead of 501 ([#802](https://github.com/lufox-digital/ldap-manager/pull/802)).
- **Most errors of a page view are pages of the application** with a link home, instead of plain text
  ([#776](https://github.com/lufox-digital/ldap-manager/pull/776)). A write that read-only mode refuses still answers
  plain text. A server error shows a reference that the log line carries as `request_id`. A request body over 4 KiB gets
  a 413 page too ([#787](https://github.com/lufox-digital/ldap-manager/pull/787)).
- The "locked" and "must change password" badges on the user page follow the live state of the account security section
  ([#815](https://github.com/lufox-digital/ldap-manager/pull/815)). The "locked" badge no longer stays after an Active
  Directory lockout has ended.
- Dependencies: `go.etcd.io/bbolt` 1.5.1 and `gofiber/storage/bbolt/v2` 2.2.9
  ([#819](https://github.com/lufox-digital/ldap-manager/pull/819)); `go.yaml.in/yaml/v3` is a direct dependency now
  ([#824](https://github.com/lufox-digital/ldap-manager/pull/824)).
- **Development environment:** the dev directory uses `dc=example,dc=local` and new volumes, so `docker compose
  --profile dev up` starts with fresh seed data ([#778](https://github.com/lufox-digital/ldap-manager/pull/778)). It
  lifts OpenLDAP's limit of 500 entries ([#804](https://github.com/lufox-digital/ldap-manager/pull/804)).

### Fixed

- **Accessibility of the web UI** ([#775](https://github.com/lufox-digital/ldap-manager/pull/775)): visible focus
  outlines and control borders, focus handling in the drawer and the command palette, names and roles for screen
  readers, headings on detail pages, last-logon markers that differ by shape, and no sideways scrolling at 320 and 375
  px.
- **The login form says what is wrong and keeps the username** after a failed sign-in or an empty field
  ([#776](https://github.com/lufox-digital/ldap-manager/pull/776)). Lists, tables and the graph have corrected labels,
  and a graph of more than 40 nodes shows names on hover or focus only.
- **Groups and graph on OpenLDAP without the memberof overlay**: the graph and the computer page show the groups whose
  member list names the entry ([#800](https://github.com/lufox-digital/ldap-manager/pull/800),
  [#788](https://github.com/lufox-digital/ldap-manager/issues/788)), and a group page lists its parent groups
  ([#784](https://github.com/lufox-digital/ldap-manager/pull/784)).
- **Removing a parent group keeps the current group on screen**, and an add form with an unknown name sends no request
  ([#784](https://github.com/lufox-digital/ldap-manager/pull/784)).
- **A page no longer shows duplicated or blank members** when another request removes a member, user, group or computer
  at the same moment ([#793](https://github.com/lufox-digital/ldap-manager/pull/793),
  [#792](https://github.com/lufox-digital/ldap-manager/issues/792)).
- The selection bar fits narrow screens and no longer covers the last rows
  ([#803](https://github.com/lufox-digital/ldap-manager/pull/803)). Disabled rows stay legible, and the web manifest
  icons load ([#786](https://github.com/lufox-digital/ldap-manager/pull/786)). Dashboard cards have equal heights, and
  table headers align with their columns ([#810](https://github.com/lufox-digital/ldap-manager/pull/810), reported in
  [#750](https://github.com/lufox-digital/ldap-manager/issues/750) by [@NoJokeFNA](https://github.com/NoJokeFNA)).

### Internal

- Refactorings and test clean-up without a change in behaviour
  ([#789](https://github.com/lufox-digital/ldap-manager/pull/789),
  [#790](https://github.com/lufox-digital/ldap-manager/pull/790),
  [#791](https://github.com/lufox-digital/ldap-manager/pull/791),
  [#794](https://github.com/lufox-digital/ldap-manager/pull/794),
  [#795](https://github.com/lufox-digital/ldap-manager/pull/795),
  [#797](https://github.com/lufox-digital/ldap-manager/pull/797),
  [#799](https://github.com/lufox-digital/ldap-manager/pull/799),
  [#801](https://github.com/lufox-digital/ldap-manager/pull/801)), new README screenshots
  ([#785](https://github.com/lufox-digital/ldap-manager/pull/785),
  [#798](https://github.com/lufox-digital/ldap-manager/pull/798)), and updates of development tools
  ([#777](https://github.com/lufox-digital/ldap-manager/pull/777),
  [#805](https://github.com/lufox-digital/ldap-manager/pull/805),
  [#806](https://github.com/lufox-digital/ldap-manager/pull/806),
  [#807](https://github.com/lufox-digital/ldap-manager/pull/807),
  [#818](https://github.com/lufox-digital/ldap-manager/pull/818),
  [#833](https://github.com/lufox-digital/ldap-manager/pull/833),
  [#834](https://github.com/lufox-digital/ldap-manager/pull/834)).

---

## [v1.9.1] - 2026-12-09

### Security

- **Pages show only what the signed-in user's own LDAP bind may read**
  ([GHSA-7g54-p9f7-pr2c](https://github.com/lufox-digital/ldap-manager/security/advisories/GHSA-7g54-p9f7-pr2c),
  [#767](https://github.com/lufox-digital/ldap-manager/pull/767), reported by
  [@NoJokeFNA](https://github.com/NoJokeFNA)). With a service account configured (`LDAP_READONLY_USER`), the lists,
  detail pages, drawers, graph, search index and home page read the service account's background cache, so a user saw
  entries and attributes that the directory's access rules hide from that user. Every page now reads a per-user
  snapshot loaded with the user's own credentials, reused for 30 seconds and dropped on logout. Graph pages are also
  kept in a page cache per user for up to 30 seconds, which logout does not clear. The password-expiry
  roster reads with the admin's own bind, and `/health` no longer returns entity counts. The service account is still
  used for the login lookup, the admin check and the health checks.
- **Authenticated pages send `Cache-Control: private, no-store`**, and the server-side page cache key can no longer be
  produced by another user's crafted query string or view cookie ([#767](https://github.com/lufox-digital/ldap-manager/pull/767)).

### Changed

- **An unreachable directory answers 503 and keeps the session**; only rejected credentials send the user back to the
  login page, and they now end the session ([#767](https://github.com/lufox-digital/ldap-manager/pull/767)).
- **Other signed-in users see a change made in the application within 30 seconds**, and on graph pages within 60
  seconds, as they see changes made outside it.
  The server holds one copy of the readable directory per active user
  ([#767](https://github.com/lufox-digital/ldap-manager/pull/767)).

---

## [v1.9.0] - 2026-11-26

### Added

- **Settings for the TLS connection to an `ldaps://` server**: `LDAP_TLS_MIN_VERSION`, `LDAP_TLS_MAX_VERSION`,
  `LDAP_TLS_CIPHER_SUITES`, `LDAP_TLS_CA_FILE` and `LDAP_TLS_SERVER_NAME`, each with a matching flag
  ([#738](https://github.com/netresearch/ldap-manager/pull/738), requested in
  [#737](https://github.com/netresearch/ldap-manager/issues/737) by [@NoJokeFNA](https://github.com/NoJokeFNA)). Go has
  not offered cipher suites with static RSA key exchange by default since 1.22, so a directory server that offers only
  such a suite, as some eDirectory installations do, failed the handshake with `remote error: tls: handshake failure`.
  Naming the suite, for example `TLS_RSA_WITH_AES_256_GCM_SHA384`, enables it. `LDAP_TLS_CA_FILE` adds CA certificates
  to the system trust store. Contradictory settings stop the app at startup with a configuration error, and a weak
  cipher suite, a minimum below TLS 1.2 or TLS settings on an `ldap://` server are logged as warnings. Without these
  settings the client keeps the Go defaults, as before.

### Security

- **The binaries and the container image are built with Go 1.27.4**, which fixes GO-2026-6859 (CVE-2026-97054), an
  HTTP/1 server crash in `net/http` ([#727](https://github.com/netresearch/ldap-manager/pull/727)). govulncheck reports
  the affected package as reachable from this code.
- **The runtime image is based on distroless `static-debian13`** instead of `static-debian12`
  ([#731](https://github.com/netresearch/ldap-manager/pull/731),
  [#735](https://github.com/netresearch/ldap-manager/pull/735)). The Debian 12 image still shipped `ca-certificates`
  20250419~deb12u1, which trusts the compromised eMudhra and Comodo roots (DLA-4845-1), and an outdated `tzdata`. The
  image still publishes `linux/amd64`, `linux/arm/v7` and `linux/arm64`.

### Changed

- Go module dependencies are updated, among them `gofiber/fiber/v3` 3.7.0, `a-h/templ` 0.3.1118 and
  `gofiber/storage/bbolt/v2` 2.2.7 ([#718](https://github.com/netresearch/ldap-manager/pull/718),
  [#719](https://github.com/netresearch/ldap-manager/pull/719),
  [#720](https://github.com/netresearch/ldap-manager/pull/720),
  [#726](https://github.com/netresearch/ldap-manager/pull/726),
  [#728](https://github.com/netresearch/ldap-manager/pull/728),
  [#730](https://github.com/netresearch/ldap-manager/pull/730),
  [#732](https://github.com/netresearch/ldap-manager/pull/732)).
- **Development environment:** the OpenLDAP containers of the dev stack, the integration tests and the e2e tests run
  `osixia/openldap` 2.6.15 instead of 1.5.0 ([#741](https://github.com/netresearch/ldap-manager/pull/741)). The dev
  stack uses new volumes and creates a self-signed LDAPS certificate on its first start, so an existing setup starts
  with fresh seed data after `docker compose --profile dev up -d`.
- The OpenLDAP-backed web tests run in CI's integration job instead of being skipped
  ([#723](https://github.com/netresearch/ldap-manager/pull/723)), the mutation testing configuration is read by gremlins
  ([#734](https://github.com/netresearch/ldap-manager/pull/734)), and the companion browser checks run again on the
  Ubuntu 26.04 runner ([#740](https://github.com/netresearch/ldap-manager/pull/740)).

---

## [v1.8.1] - 2026-10-23

### Security

- **The binaries and the container image are built with Go 1.27.3.** Go 1.27.3 makes `crypto/x509` reject certificate
  chains that contain the compromised eMudhra intermediate certificates (CVE-2026-111943,
  [golang/go#82345](https://github.com/golang/go/issues/82345)). This affects the TLS connection to the LDAP server.
  v1.8.0 was built with Go 1.27.1 and accepts those chains.

### Changed

- Go module dependencies are updated, among them `gofiber/fiber/v3` 3.6.1, `go-ldap/ldap/v3` 3.4.15, `a-h/templ`
  0.3.1070 and `valyala/fasthttp` 1.76.0
  ([#702](https://github.com/netresearch/ldap-manager/pull/702),
  [#704](https://github.com/netresearch/ldap-manager/pull/704),
  [#708](https://github.com/netresearch/ldap-manager/pull/708),
  [#709](https://github.com/netresearch/ldap-manager/pull/709),
  [#713](https://github.com/netresearch/ldap-manager/pull/713)).

### Fixed

- The companion fixture server answers a malformed escape with 400
  ([#700](https://github.com/netresearch/ldap-manager/pull/700)).

---

## [v1.8.0] - 2026-09-29

### Added

- **An animated wizard gopher on the login page**
  ([#690](https://github.com/netresearch/ldap-manager/pull/690) by
  [@jonasgwozdz](https://github.com/jonasgwozdz)). It follows the pointer and performs a staff strike when it is
  activated or the login form is submitted. On submit the native POST waits for 1.4 seconds of animation progress and
  then replays once with its original submitter and CSRF field; a four-second safety deadline releases the login if
  rendering stalls, and hidden, removed, paused or failed avatars release it at the next timer check. Reduced motion
  and unavailable WebGL 2 submit immediately, and the application logo stays as the fallback without JavaScript. The
  avatar reads no credentials. Three.js 0.186.1 is vendored and served locally under the existing CSP.
- The companion's browser checks run in CI (`Companion checks`), and the E2E login helper waits for the resulting
  navigation instead of sleeping a fixed 500 ms.

---

## [v1.7.0] - 2026-09-21

### Added

- **`TRUSTED_PROXIES` / `--trusted-proxies`** names the peers whose `X-Forwarded-*` headers the app believes, as
  comma-separated IP addresses or CIDR ranges
  ([#681](https://github.com/netresearch/ldap-manager/pull/681)). The default is the list the code carried
  hard-coded — `127.0.0.0/8`, `::1/128`, `172.16.0.0/12` — so an upgrade changes nothing. A TLS terminator on another
  network, such as a Kubernetes pod range or an external load balancer, could not be trusted before and left the app
  reading its own scheme as plain HTTP, which the CSRF middleware answers with `csrf: origin does not match host`.
  Keep the list narrow: it also decides whose `X-Forwarded-For` the login rate limiter counts against. Entries are
  validated at startup, and an IPv4-mapped entry is refused — `::ffff:0:0/96` parses as `0.0.0.0/0` and would trust
  every IPv4 peer there is.

### Fixed

- **The LDAP connection pool exists now.** The seven `LDAP_POOL_*` settings were parsed and read by nobody, so the
  service account client ran on direct connections and both health endpoints, which gate on pool statistics, reported
  failure: `/health` said `overall_healthy: false` and `/health/ready` answered 503 whenever a service account was
  configured ([#684](https://github.com/netresearch/ldap-manager/pull/684),
  [#677](https://github.com/netresearch/ldap-manager/issues/677)). The pool is attached to the service account client
  alone — the per-request clients built from a logged-in user's credentials stay unpooled, or every login would warm a
  pool of its own. `LDAP_POOL_MAX_LIFETIME` is accepted and has no effect, because the library's pool keeps no
  connection age; it warns when set, and the docs no longer recommend it.
- **A failed login over plain HTTP now says why** ([#679](https://github.com/netresearch/ldap-manager/pull/679),
  reported in [#678](https://github.com/netresearch/ldap-manager/issues/678) by
  [@grinapo](https://github.com/grinapo)). Cookies are marked `Secure` by default, and a browser keeps such a cookie
  over plain HTTP only for loopback addresses, so reaching the app by IP or hostname over `http://` left every login
  POST without its CSRF cookie. The middleware answered `csrf: token invalid`, which names the token rather than the
  cause. The log now names `COOKIE_SECURE`, and the README marks the Quick Start as loopback-only and gains a
  Production setup section.
- **The command palette navigates by origin comparison.** Its guard against a tampered `data-href` inspected the first
  two characters, and browsers strip tabs and newlines before navigating, so `"/<TAB>/evil.example"` passed it and
  went cross-origin. The URL is no longer read back from the DOM at all: rows keep their entry and the link is rebuilt
  from it ([#685](https://github.com/netresearch/ldap-manager/pull/685)).
- **`docker build --target=dev` works again**, and the three base images are pinned by the digest of their multi-arch
  index ([#685](https://github.com/netresearch/ldap-manager/pull/685)). The stage still installed bun through
  `curl | bash` and copied `package.json` and `bun.lock`, both removed when the frontend went Go-only.
- **`/debug/ldap-pool` keeps reporting real numbers** after the simple-ldap-go upgrade
  ([#676](https://github.com/netresearch/ldap-manager/pull/676)): the client asks for `EnableMetrics` explicitly, so
  `GetPoolStats()` returns measurements instead of zeros indistinguishable from an idle server.

### Changed

- **simple-ldap-go v1.16.0 → v1.18.1** ([#684](https://github.com/netresearch/ldap-manager/pull/684),
  [#685](https://github.com/netresearch/ldap-manager/pull/685)). v1.18.0 makes `GetPoolStats` report the pool's real
  counts and honours the optimization flags; it also removed the host-name mock, so a client built against a fixture
  host now dials it. v1.18.1 carries a fix contributed from this work: the pool read a connection's fields after
  handing it back, which raced a concurrent `Get`
  ([simple-ldap-go#254](https://github.com/netresearch/simple-ldap-go/pull/254)).
- **Go 1.27.0 directive, toolchain go1.27.1** ([#683](https://github.com/netresearch/ldap-manager/pull/683)), with
  Renovate bumping the toolchain directive again — Dependabot does not.
- **The two broken compose dev containers are gone**
  ([#687](https://github.com/netresearch/ldap-manager/pull/687)). `ldap-manager-dev` built the release stage from
  binaries that no local build produces, `ldap-manager-test` ran `make check` without the linters installed, and
  neither had worked since April. nginx now proxies `https://localhost:8443` to the app run with `make dev`.

### Internal

- **Four architecture decision records** under `docs/adr/` replace the nine plans and three specs that drove the UI
  revamp ([#680](https://github.com/netresearch/ldap-manager/pull/680)); the work they described has shipped.
- **Every pre-commit hook passes on a whole-tree run**
  ([#680](https://github.com/netresearch/ldap-manager/pull/680),
  [#685](https://github.com/netresearch/ldap-manager/pull/685)). markdownlint went from 3,737 findings to none,
  `go-test-mod` no longer aborts with `go: -race requires cgo`, and `check-yaml`, `detect-secrets` and `hadolint` are
  clean.
- **Code scanning went from 42 open alerts to one** — the rest fixed in code or dismissed with a recorded reason. The
  remaining one asks for an OpenSSF Best Practices badge; `docs/development/openssf-badge-evidence.md` collects the
  answers ([#688](https://github.com/netresearch/ldap-manager/pull/688)).
- Coverage threshold raised from 60 % to 77 % ([#667](https://github.com/netresearch/ldap-manager/pull/667)); the
  Renovate config drops a rule that could no longer match
  ([#686](https://github.com/netresearch/ldap-manager/pull/686)).
- Dependency and hook updates: Go 1.27.1 and docker/dockerfile v1.27 images
  ([#673](https://github.com/netresearch/ldap-manager/pull/673),
  [#674](https://github.com/netresearch/ldap-manager/pull/674)); gofiber/storage/bbolt v2.2.0
  ([#675](https://github.com/netresearch/ldap-manager/pull/675)); hadolint v2.15.1, markdownlint-cli v0.49.1,
  pre-commit-hooks v6.0.0 and detect-secrets v1.5.0
  ([#668](https://github.com/netresearch/ldap-manager/pull/668),
  [#669](https://github.com/netresearch/ldap-manager/pull/669),
  [#670](https://github.com/netresearch/ldap-manager/pull/670),
  [#671](https://github.com/netresearch/ldap-manager/pull/671),
  [#672](https://github.com/netresearch/ldap-manager/pull/672)).

---

## [v1.6.0] - 2026-08-26

### Changed

- **The web layer now runs on Fiber v3** ([#662](https://github.com/netresearch/ldap-manager/pull/662)). Wire-visible:
  bare redirects answer **303 See Other** instead of 302 Found (monitoring runbooks in `docs/operations/` updated
  accordingly), and JSON responses carry `; charset=utf-8`. Behavioral hardening inherited from v3: the CSRF
  middleware additionally enforces Origin/Referer/Sec-Fetch-Site consistency on unsafe methods, and `c.IP()` resolves
  the real peer past the trusted proxies instead of echoing the raw X-Forwarded-For — strengthening the login rate
  limiter against forged-XFF evasion. Sessions use v3's pooled store (released after every use), static assets the v3
  static middleware.
- **Go toolchain 1.27.0** ([#653](https://github.com/netresearch/ldap-manager/pull/653),
  [#655](https://github.com/netresearch/ldap-manager/pull/655)); all Go dependencies updated across the module graph
  and the broken pre-commit chain repaired ([#661](https://github.com/netresearch/ldap-manager/pull/661)).
- **Renovate no longer manages Go modules** — Dependabot owns them, ending duplicate racing update PRs ([#664](https://github.com/netresearch/ldap-manager/pull/664)).

### Fixed

- Bulk toolbar POSTs send the CSRF token, so bulk actions work again under the strict token check ([#659](https://github.com/netresearch/ldap-manager/pull/659)).

### Security

- `simple-ldap-go` updated to [v1.16.0](https://github.com/netresearch/simple-ldap-go/releases/tag/v1.16.0), closing
  the upstream `CheckPasswordForDN` user-enumeration timing oracle
  ([simple-ldap-go#219](https://github.com/netresearch/simple-ldap-go/issues/219),
  [#665](https://github.com/netresearch/ldap-manager/pull/665)).
- `moby/go-archive` security update ([#650](https://github.com/netresearch/ldap-manager/pull/650)).

### Internal

- The test-fixture `unsafe` writes promised gone in the v1.5.1 notes are gone: `cachetest` builds fixtures via
  `ldap.NewObject` ([#633](https://github.com/netresearch/ldap-manager/pull/633)).
- CI housekeeping: zizmor config for first-party reusables, deprecated gitleaks secret mapping dropped, scanner
  wording synced ([#636](https://github.com/netresearch/ldap-manager/pull/636),
  [#637](https://github.com/netresearch/ldap-manager/pull/637),
  [#639](https://github.com/netresearch/ldap-manager/pull/639),
  [#640](https://github.com/netresearch/ldap-manager/pull/640)).

---

## [v1.5.1] - 2026-07-28

### Security

- **Go toolchain moves to 1.26.5** — module `go 1.26`, `toolchain go1.26.5`
  ([#630](https://github.com/netresearch/ldap-manager/pull/630)). Clears the standard-library advisories govulncheck
  reported as affecting the binary — the exact count depends on the patch release compared against, so they are named
  rather than counted: GO-2026-5856 (`crypto/tls`), GO-2026-5039 (`net/textproto`), GO-2026-5037 (`crypto/x509`) and
  GO-2026-4971 (`net`).

### Changed

- **gosec is a blocking check** ([#630](https://github.com/netresearch/ldap-manager/pull/630),
  [netresearch/.github#312](https://github.com/netresearch/.github/pull/312)). It flagged four sites here; **none was
  a defect**. The `//nolint:gosec` comments they carried — which only golangci-lint reads — became `#nosec`
  annotations stating a reason gosec itself records. No code behaviour changed.
  - G402 (TLS verification disabled): `TLSSkipVerify` is a plain bool, default `false`, set only by an operator
  through `LDAP_TLS_SKIP_VERIFY` / `--tls-skip-verify`, and enabling it logs a startup warning. It is never derived
  from request data.
  - G404 (weak randomness): `math/rand/v2` supplies backoff jitter in `internal/retry` — no token, nonce or session ID.
  - G103 (unsafe) ×2: the test-fixture helpers in `internal/ldap_cache/cachetest` write simple-ldap-go's unexported
  `Object.dn`/`cn` through reflection, because that library exposed no constructor taking them
  ([simple-ldap-go#191](https://github.com/netresearch/simple-ldap-go/issues/191)). It now has `NewObject`; the
  `unsafe` goes once a release carrying it is picked up here.
- **Mutation testing covers the whole tree** ([#631](https://github.com/netresearch/ldap-manager/pull/631)). The
  `*_templ.go` sources are generated and not committed, so gremlins could not compile `internal/web/templates` — nor
  `internal/web` and `cmd/ldap-manager`, which depend on it. It reported the three as `[build failed]`, then aborted
  before gathering coverage, and the job stayed green publishing a score of 0%; `internal/web` is the handler, auth
  and routing layer. The run now generates templ sources first via `pre-build-cmd`
  ([netresearch/.github#314](https://github.com/netresearch/.github/pull/314)), which also makes `[build failed]` fail
  the job. First score over the full tree: **57.07%**.

### Removed

- Go Report Card badge ([#629](https://github.com/netresearch/ldap-manager/pull/629)) — the service is sunset.

### Dependencies

- `github.com/gofiber/storage/bbolt/v2` v2.1.8 → v2.1.9 ([#628](https://github.com/netresearch/ldap-manager/pull/628)).

---

## [v1.5.0] - 2026-07-24

### Added

- **Password-expiry roster** ([#626](https://github.com/netresearch/ldap-manager/pull/626), closes
  [ldap-selfservice-password-changer#628](https://github.com/netresearch/ldap-selfservice-password-changer/issues/628)).
  A new admin-only `/password-expiry` page lists accounts whose LDAP password is expiring, resolved live via
  [simple-ldap-go](https://github.com/netresearch/simple-ldap-go) v1.13.0. It shows four states — expiring,
  must-change, never-expires, unknown — as status badges, defaults to accounts due within a window (`?days=`, default
  30) with a **Show all accounts** toggle, and is reachable only by admins.
  - New `LDAP_ADMIN_GROUP` (`--admin-group`): an admin is a member of this group **or** carries Active Directory's
  `adminCount=1`. On OpenLDAP, which has no `adminCount`, the group is the only way to grant access. Group membership
  is read from `memberOf` (Active Directory populates it automatically; OpenLDAP needs the `memberof` overlay).
  - The roster is resolved live from the directory, not the background cache, which cannot compute expiry; on OpenLDAP
  expiry needs the `ppolicy` overlay.

### Fixed

- **DOM XSS in the command palette** ([#625](https://github.com/netresearch/ldap-manager/pull/625)). The palette now
  validates the navigation target before following it.
- **End-to-end tests** migrate to the renamed `playwright-go` module ([#621](https://github.com/netresearch/ldap-manager/pull/621)).

### Dependencies

- Routine Renovate/Dependabot updates across Go modules, Docker base images (Alpine 3.24.1, `docker/dockerfile` v1.25)
  and CI actions.

---

## [v1.4.1] - 2026-04-27

### Fixed

- **Release pipeline:** Switch to `release-go-app.yml` atomic-release orchestrator. Previous pipeline created an
  immutable GitHub Release before the binaries job could attach assets, causing v1.3.0 and v1.4.0 to ship without
  binaries or container images (HTTP 422 "Cannot upload assets to an immutable release"). The orchestrator publishes
  atomically at the end after binaries + container builds succeed.
- **README:** Repair broken CI/Container badges — workflow files were renamed (`quality.yml` → `ci.yml`, `docker.yml`
  → `container.yml`) without updating the README.

---

## [v1.4.0] - 2026-04-25

### Added

- **Phase 3 graph view (Slices 1–6):** Server-rendered relationship graph with JSON endpoint, interactive JS canvas,
  list-page Graph mode (toggle + persistent selection), drawer pivots, weighted layout (degree-scaled disc +
  parent-anchored angles), and axe-core a11y ratchet. Includes "View relationships" drawer pivot, dark-mode + zoom
  anchoring, scroll-anchor fixes.
- **Table view:** New per-page Table mode for `/users`, `/groups`, `/computers` with persistent List/Table/Graph
  selection. Server-rendered sortable column headers + client-side filter widget.

### Fixed

- `FindUsers` cache excludes AD computer accounts.
- Subheader layout, page width, dark-mode and console-mode polish across list/detail pages.

---

## [v1.3.0] - 2026-04-24

### Added

- **UI revamp Phase 1:** Command-first interface with ⌘K palette, pin/unpin, recents, detail drawer. New hybrid
  light/dark theme (Inter sans in light, monospace in dark). WCAG 2.2 AAA conformance on all new surfaces, verified in
  CI via axe-core.
- **UI revamp Phase 2:** Inline-edit for user email + description in the drawer via htmx; last-logon filter chips on
  `/users` (last 24h / 7d / 30d / never); toggleable OU tree rail on `/users`, `/groups`, `/computers` populated from
  distinct immediate-OU values in the cache.
- **UI revamp Phase 3:** Bulk add-to-group, bulk + single disable (AD-gated, adminCount-based Privileged), and bulk
  delete for groups + computers with session flash. Per-row checkboxes feed a floating bulk-bar that POSTs
  `target_dn[]` + `group_dn` to `/users/bulk?action=add-to-group`. CSP-safe (external `v2-bulk.js`, `createElement` /
  `textContent` only).
- **Phase 3 graph view deferral note:** `docs/superpowers/specs/2026-04-20-ui-revamp-phase-3-graph-view-deferred.md` —
  captures the rough shape and dependencies for the deferred relationship graph view.

### Changed

- Pinned-store hardening: hashed buckets, nil-safe, configurable path.
- Use `ldap.ParseDN` for OU extraction with deterministic entry sort.

### Removed

- Tailwind CSS, PostCSS, TypeScript, Bun, and all associated build tooling (`package.json`, `bun.lock`,
  `tsconfig.json`, `tailwind.config.js`, `postcss.config.mjs`, concurrently, nodemon, tsc, postcss-\*). The Go binary
  now builds assets itself via `templ generate` and ships Pico CSS + a hand-written `app.css` + vendored htmx
  directly.

---

## [v1.2.0] - 2026-04-16

### Fixed

- Upgrade `simple-ldap-go` v1.9.0 → v1.10.0 — fixes password change bug and adds consistent `ValidateSAMAccountName`
  input validation across all entrypoints

### Changed

- **Migrate from pnpm to Bun** — faster installs, resolves broken `pnpm audit` (npm retired audit API endpoint)
- All CI workflows, Dockerfile, Makefile updated for Bun
- Remove duplicate `pnpm audit` from quality.yml (covered by reusable `node-audit.yml`)

### Added

- `--version` flag — prints version, commit hash, and build timestamp
  ([#462](https://github.com/netresearch/ldap-manager/pull/462) by @liberodark)
- CONTRIBUTING.md with contribution guidelines
- CHANGELOG.md
- Release labeler workflow for automatic PR/issue tagging

### Dependencies

- `simple-ldap-go` v1.9.0 → v1.10.0
- `testcontainers-go` v0.40.0 → v0.42.0
- `valyala/fasthttp` v1.69.0 → v1.70.0
- `go.opentelemetry.io/otel` v1.41.0 → v1.43.0
- All Node dependencies upgraded to latest (Tailwind 4.2.2, PostCSS 8.5.10, TypeScript 6.0.2)

---

## [v1.1.1] - 2026-01-12

### Fixed

- Restored Docker HEALTHCHECK with built-in `--health-check` flag ([#385](https://github.com/netresearch/ldap-manager/pull/385))
  - Added `--health-check` CLI flag that performs HTTP health check against `/health/live`
  - Works with distroless images (no shell/curl required)

### Changed

- Replaced go-mutesting with gremlins for mutation testing ([#379](https://github.com/netresearch/ldap-manager/pull/379))

### Testing

- Added mutation-killing tests for retry package ([#380](https://github.com/netresearch/ldap-manager/pull/380))
- Added mutation-killing tests for Parse function ([#382](https://github.com/netresearch/ldap-manager/pull/382))

---

## [v1.1.0] - 2025-12-29

### Added

- **Enhanced Detail Views**: Email, description, copy-to-clipboard for users/groups/computers ([#373](https://github.com/netresearch/ldap-manager/pull/373))
- **GUI Rework**: Theme switching (light/dark/system), density controls, accessibility improvements ([#370](https://github.com/netresearch/ldap-manager/pull/370))
- **Client-side Search**: Real-time search filter for users, groups, and computers lists
- **Searchable Combobox**: Filterable dropdown for user/group selection
- **Rate Limiting**: Rate limiting for authentication endpoints
- **Graceful Shutdown**: Proper signal handling with context propagation
- **Retry Logic**: Exponential backoff for LDAP operations
- **TLS Skip Verify**: Support for self-signed certificates
- **WCAG Compliance**: Title attributes and accessibility improvements

### Fixed

- LDAP DN handling for special characters ([#371](https://github.com/netresearch/ldap-manager/pull/371))
- Invalid UTF-8 handling in URL parsing ([#369](https://github.com/netresearch/ldap-manager/pull/369))
- Data race in template cache Get method
- CSS cache busting for old versions

### Changed

- Updated Go to 1.25.x
- Updated simple-ldap-go to v1.6.0
- Updated Tailwind CSS to v4.1.x

---

## [v1.0.8] - 2025-02-14

### Fixed

- CSS build process

---

## [v1.0.7] - 2025-01-31

### Changed

- Dependency updates (pnpm, tailwindcss, prettier)

---

## [v1.0.6] - 2024-11-13

### Changed

- Updated Go to 1.23
- Various dependency updates

---

## Earlier Releases

For releases prior to v1.0.6, see the [GitHub Releases](https://github.com/netresearch/ldap-manager/releases) page.
