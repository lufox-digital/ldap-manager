# LDAP Manager

[![Template Drift](https://github.com/lufox-digital/ldap-manager/actions/workflows/check-template-drift.yml/badge.svg)](https://github.com/lufox-digital/ldap-manager/actions/workflows/check-template-drift.yml)
[![managed by lufox-digital/.github templates](https://img.shields.io/badge/template-lufox--digital%2F.github-2563EB?logo=github)](https://github.com/lufox-digital/.github/tree/main/templates/go-app)

<div align="center">

<img src="./internal/web/static/logo.webp" height="256" alt="LDAP Manager Logo">

**Web-based LDAP administration interface for managing users, groups, and computers.**

Supports both Active Directory and OpenLDAP with per-user credential binding.

[![CI](https://github.com/lufox-digital/ldap-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/lufox-digital/ldap-manager/actions/workflows/ci.yml)
[![Container](https://github.com/lufox-digital/ldap-manager/actions/workflows/container.yml/badge.svg)](https://github.com/lufox-digital/ldap-manager/actions/workflows/container.yml)
[![codecov](https://codecov.io/gh/lufox-digital/ldap-manager/graph/badge.svg)](https://codecov.io/gh/lufox-digital/ldap-manager)
[![License: MIT](https://img.shields.io/github/license/lufox-digital/ldap-manager)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/lufox-digital/ldap-manager)](go.mod)
[![Release](https://img.shields.io/github/v/release/lufox-digital/ldap-manager)](https://github.com/lufox-digital/ldap-manager/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-ldap--manager-blue?logo=docker)](https://github.com/lufox-digital/ldap-manager/pkgs/container/ldap-manager)

</div>

## Features

- Browse, search, and filter users, groups, and computers
- Export a filtered list or a selection of users, groups, or computers as CSV, JSON or LDIF
- Compare two users side by side: attributes and direct group memberships
- View and edit user details, group memberships, and attributes
- Per-user LDAP credential binding (no shared admin account required)
- Active Directory and OpenLDAP support with automatic detection
- Direct-bind authentication fallback for non-person accounts
- Configurable via environment variables or command-line flags
- LDAP connection pooling with health checks
- LRU caching with background refresh
- Distroless Docker image (13 MB, nonroot, read-only filesystem)
- Multi-platform builds (linux/amd64, linux/arm64, darwin, windows)

## Quick Start (local test run)

This section gets the app running on your own machine. It is not a production
setup — see [Production setup](#production-setup) before serving it to anyone else.

### Docker (Recommended)

```bash
docker run -d --name ldap-manager \
  -e LDAP_SERVER=ldaps://dc1.example.com:636 \
  -e LDAP_BASE_DN="DC=example,DC=com" \
  -e LDAP_READONLY_USER=readonly \
  -e LDAP_READONLY_PASSWORD=password \
  -e LDAP_IS_AD=true \
  -p 3000:3000 \
  ghcr.io/lufox-digital/ldap-manager:latest
```

Open <http://localhost:3000> and log in with your LDAP credentials.

Plain HTTP works on `localhost` only. Cookies are marked `Secure` by default, and
a browser keeps such a cookie over plain HTTP only for loopback addresses. Reach
the same container by IP or hostname over `http://` and every login fails with
`csrf: token invalid`, because the browser discarded the CSRF cookie. Put TLS in
front, or set `COOKIE_SECURE=false`.

### Docker Compose (Development)

The project includes a directory to develop against — OpenLDAP with seed data and ACLs, phpLDAPadmin, and an nginx TLS
reverse proxy:

```bash
docker compose --profile dev up -d   # OpenLDAP, phpLDAPadmin, nginx
make dev                             # the app itself, with templ watching
```

This gives you:

- **OpenLDAP** with pre-configured users (`admin/admin`, `jdoe/password`, `jsmith/password`)
- **phpLDAPadmin** on <http://localhost:8080>
- **nginx** TLS reverse proxy on <https://localhost:8443>, forwarding to the app you run with `make dev`

The app runs on the host rather than in a container, which is what makes the reload fast. HTTPS through nginx is also
the way to exercise the default `COOKIE_SECURE=true` locally — see [Production setup](#production-setup).

### Native Build

Prerequisites: Go 1.27+, [templ CLI](https://github.com/a-h/templ).

```bash
templ generate
go build -o ldap-manager ./cmd/ldap-manager

./ldap-manager \
  --ldap-server ldaps://dc1.example.com:636 \
  --active-directory \
  --base-dn DC=example,DC=com \
  --readonly-user readonly \
  --readonly-password readonly
```

The server listens on port 3000 by default. Set the `PORT` environment variable to override.

### Stack

Go + Fiber + Templ on the backend; [Pico CSS](https://picocss.com/) +
a hand-written `internal/web/static/app.css` + vendored htmx on the
frontend. No Node.js toolchain — vendored files are refreshed with
`bash scripts/vendor.sh`, which verifies SHA-256 checksums against
`scripts/vendor.lock`.

## Production setup

The app speaks plain HTTP and has no TLS of its own. Terminate TLS in front of it
(Traefik, nginx, Caddy) and keep `COOKIE_SECURE=true`, which is the default.

Three settings have to agree, or logins fail with a CSRF error:

- **The browser must reach the site over HTTPS.** Otherwise it discards the
  `Secure` session and CSRF cookies, and the login POST arrives without them.
- **The proxy must be trusted.** `TRUSTED_PROXIES` defaults to `127.0.0.0/8`,
  `::1/128` and `172.16.0.0/12`, which covers a sidecar terminator. A terminator
  on another network — a Kubernetes pod range, an external load balancer — has to
  be named, or the app keeps believing it serves plain HTTP and the CSRF
  middleware rejects the browser's `https://` origin with
  `csrf: origin does not match host`.

  The list also decides which address the login rate limiter and the
  [limit of the guest pages](docs/user-guide/configuration.md#anonymous-browsing)
  count against and the log names: the last address in `X-Forwarded-For` that is
  not in the list. Without one it is the address of a proxy. For one count per
  client:

  - name every proxy between the clients and the app. The address of a proxy that
    is missing in the list counts for everybody behind it, so 20 wrong
    passwords block them all.
  - let no client address match the list, or the client chooses the address it is
    counted under. The default contains `172.16.0.0/12`, which some networks use
    for their clients. Docker networks lie in it as well: a proxy in a container
    on an IPv4-only network sees IPv6 clients and clients on the host with the
    address of the network's gateway. In both cases set `TRUSTED_PROXIES` to the
    fixed address of the proxy, such as `172.20.0.10`, instead of a range. The
    clients that arrive with the address of the gateway then share one count;
    give the Docker network IPv6 to count IPv6 clients apart.
  - let each proxy write `X-Forwarded-For`, as Traefik does and nginx does with
    `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`. The app cannot
    tell a header that a proxy passes on unchanged from one that it wrote. An
    address with a port is not read: all clients behind a proxy that writes one
    share one count, that of the proxy.
  - let clients reach the app through the proxy only.

  Five failed sign-ins with one user name from one address block that name from
  that address for 15 minutes, and 20 with any names block the address. Failed
  sign-ins with one name add up for 15 minutes from the first of them, then they
  are forgotten. A blocked name keeps them until its block ends. An IPv6 address
  counts together with its whole `/64`. Attempts whose password check still runs
  count, too. A sign-in clears the failed attempts of its own user name only, and
  none after a direct bind, as with `cn=admin`. The limits have no setting.

  Each instance of the app counts in its own memory, and a restart forgets the
  counts. N instances behind a load balancer therefore allow up to N times as
  many attempts. The same holds for the limits of the directory search and of
  the guest pages. A load balancer that sends each client address to the same
  instance, as nginx does with `ip_hash`, keeps the count of an address in one
  place while that instance runs. For one limit over all instances, limit the
  requests at the proxy.
- **`COOKIE_SECURE=false` belongs to plain-HTTP deployments only.** It stops the
  cookie problem and nothing else: credentials still cross the network in the
  clear. Use it for a local trial, not for a service others log into.

## Configuration

All options can be set via environment variables, a `.env` file, or command-line flags. Run `./ldap-manager --help` for
the full list.

| Environment Variable     | Flag                   | Default                             | Description                                                |
| ------------------------ | ---------------------- | ----------------------------------- | ---------------------------------------------------------- |
| `LDAP_SERVER`            | `--ldap-server`        | (required)                          | LDAP URI (`ldap://` or `ldaps://`)                         |
| `LDAP_BASE_DN`           | `--base-dn`            | (required)                          | Base DN for LDAP searches                                  |
| `LDAP_IS_AD`             | `--active-directory`   | `false`                             | Enable Active Directory mode                               |
| `LDAP_READONLY_USER`     | `--readonly-user`      |                                     | Service account DN for background cache                    |
| `LDAP_READ_ONLY_MODE`    | `--read-only-mode`     | `false`                             | Disable all LDAP writes through the web app                |
| `DISABLE_EXPORT`         | `--disable-export`     | `false`                             | Turn off the export of the list pages                      |
| `EXPORT_MAX_ENTRIES`     | `--export-max-entries` | `0`                                 | Refuse an export of more entries (`0`: no cap)             |
| `LDAP_READONLY_PASSWORD` | `--readonly-password`  |                                     | Service account password                                   |
| `LDAP_ADMIN_GROUP`       | `--admin-group`        |                                     | Group DN of the administrators; needs the service account  |
| `LDAP_UNLOCK_GROUP`      | `--unlock-group`       |                                     | Group DN whose members may unlock locked accounts          |
| `LDAP_ALLOWED_USERS`     | `--allowed-users`      |                                     | Usernames that may sign in, comma-separated                |
| `LDAP_ALLOWED_GROUPS`    | `--allowed-groups`     |                                     | Group DNs whose members may sign in, separated by `;`      |
| `LDAP_TLS_SKIP_VERIFY`   | `--tls-skip-verify`    | `false`                             | Skip TLS certificate verification                          |
| `LDAP_TLS_MIN_VERSION`   | `--tls-min-version`    | `1.2`                               | Minimum TLS version for LDAPS (`1.0` to `1.3`)             |
| `LDAP_TLS_MAX_VERSION`   | `--tls-max-version`    | highest supported                   | Maximum TLS version for LDAPS (`1.0` to `1.3`)             |
| `LDAP_TLS_CIPHER_SUITES` | `--tls-cipher-suites`  | Go defaults                         | TLS 1.0 to 1.2 cipher suites, comma-separated IANA names   |
| `LDAP_TLS_CA_FILE`       | `--tls-ca-file`        |                                     | PEM CA file, trusted in addition to the system store       |
| `LDAP_TLS_SERVER_NAME`   | `--tls-server-name`    | host of `LDAP_SERVER`               | Host name for SNI and certificate verification             |
| `PORT`                   |                        | `3000`                              | HTTP listen port                                           |
| `COOKIE_SECURE`          | `--cookie-secure`      | `true`                              | Require HTTPS for cookies                                  |
| `TRUSTED_PROXIES`        | `--trusted-proxies`    | `127.0.0.0/8,::1/128,172.16.0.0/12` | Peers whose `X-Forwarded-*` headers are believed           |
| `PERSIST_SESSIONS`       | `--persist-sessions`   | `false`                             | Persist sessions to BoltDB                                 |
| `SESSION_DURATION`       | `--session-duration`   | `30m`                               | Session lifetime                                           |
| `LOG_LEVEL`              | `--log-level`          | `info`                              | Log level (trace, debug, info, warn, error)                |
| `UI_BRAND`               | `--ui-brand`           | `default`                           | Look of the web UI: `default` or `lufox` (see below)       |

`LDAP_ANONYMOUS_BROWSING` and its scope let visitors browse a part of the directory without a sign-in; it is off by
default. See [Anonymous browsing](docs/user-guide/configuration.md#anonymous-browsing).

The `LDAP_TLS_*` options apply to `ldaps://` connections; see
[SSL/TLS for LDAPS](docs/user-guide/configuration.md#ssltls-for-ldaps).

`UI_BRAND=lufox` switches the web UI to the Lufox Digital preset: Lufox colours in light and dark mode, the
self-hosted Manrope and IBM Plex fonts, the Lufox logo, Material Symbols icons, 4 px corners without shadows, and a
footer with the Lufox Impressum and Datenschutz links. The default keeps the stock look. Any other value stops the
server at startup. See [Appearance](docs/user-guide/configuration.md#appearance).

Every page reads the directory with the signed-in user's own credentials, so a user sees only the entries and
attributes that the directory's access rules let that user read. Each user's read is reused for 30 seconds and dropped
on logout, so other signed-in users see a change within 30 seconds, and the server holds one copy of the readable
directory per active user. When the directory rejects a user's stored password, that session ends. The service
account is used only to find an account at login, to decide who is an admin, and for the health checks. When no
readonly user is configured, the background cache is disabled and those three functions are limited accordingly.

### Password-expiry roster

`/password-expiry` lists accounts whose LDAP password is expiring, resolved live via
[simple-ldap-go](https://github.com/lufox-digital/simple-ldap-go)'s expiry API. It is **admin-only**. The admin
check reads the service account's cache, so without a service account (`LDAP_READONLY_USER` and
`LDAP_READONLY_PASSWORD`) nobody is an admin, whatever `LDAP_ADMIN_GROUP` says, and the roster is closed to everyone.
The roster itself reads with the admin's own credentials, so it lists only accounts that the admin may read.

An admin is a member of `LDAP_ADMIN_GROUP` **or** an account carrying Active Directory's `adminCount=1`. Note that
`adminCount` is *sticky*: Active Directory sets it when an account joins a protected group and never clears it on
removal, so an account that was ever privileged keeps roster access. Prefer `LDAP_ADMIN_GROUP` membership where you want
access to track current privilege. On OpenLDAP there is no `adminCount`, so `LDAP_ADMIN_GROUP` is the only way to grant
access — without it, the roster is reachable by no one. Group membership counts when either the user's `memberOf` or
the group's own `member` list names the user, so with a `groupOfNames` admin group the gate also works on OpenLDAP
without the `memberof` overlay.

The default view shows accounts due within a window (`?days=`, default 30, capped at 366); a **Show all accounts**
toggle adds the never-expires and unknown accounts with a status badge. On OpenLDAP, expiry needs the `ppolicy` overlay;
accounts the directory reports nothing about show as `unknown`. So do accounts whose password policy the admin may not
read, or for which the admin cannot tell which policy applies. The default view says how many accounts have no known
expiry, since it does not list them. To resolve those with an unreadable policy, give the admin read and search access to
`pwdPolicySubentry` on the user entries and to `pwdMaxAge` on the policy entries.

### Traefik Integration

For production deployments behind Traefik:

```bash
docker network create traefik

# In .env:
TRAEFIK_ENABLE=true
TRAEFIK_HOST=example.com
# Access: https://ldap-manager.example.com
```

## Screenshots

| Users List                                                                    | User Detail                                                                          |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| <img src="./docs/assets/ldap_manager_users.png" width="400" alt="Users List"> | <img src="./docs/assets/ldap_manager_user_detail.png" width="400" alt="User Detail"> |

| Groups List                                                                     | Group Detail                                                                           |
| ------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| <img src="./docs/assets/ldap_manager_groups.png" width="400" alt="Groups List"> | <img src="./docs/assets/ldap_manager_group_detail.png" width="400" alt="Group Detail"> |

## Docker Image

Published to [GitHub Container Registry](https://github.com/lufox-digital/ldap-manager/pkgs/container/ldap-manager):

- **13 MB** distroless runtime (nonroot UID 65532, read-only filesystem, no shell)
- Multi-platform: `linux/amd64`, `linux/arm64`, `linux/arm/v7`
- OCI-compliant labels and health check built in

```bash
docker run -d --name ldap-manager \
  -v /etc/ssl/certs:/etc/ssl/certs:ro -p 3000:3000 \
  ghcr.io/lufox-digital/ldap-manager:latest \
  --ldap-server ldaps://dc1.example.com:636 \
  --base-dn DC=example,DC=com
```

## Documentation

Full documentation is available in [`docs/`](docs/):

- **[Documentation Index](docs/INDEX.md)** - Complete navigation with cross-references
- **[Installation Guide](docs/user-guide/installation.md)** - Setup and deployment
- **[Configuration Reference](docs/user-guide/configuration.md)** - All options
- **[Architecture Overview](docs/development/architecture.md)** - System design
- **[Development Setup](docs/development/setup.md)** - Local environment
- **[Contributing](docs/development/contributing.md)** - Code standards and workflow

## Accessibility

LDAP Manager's login page conforms to [WCAG 2.2](https://www.w3.org/TR/WCAG22/) Level AAA in *comfortable* density (the
default on touch devices, narrow viewports, and under `prefers-reduced-motion`). In *compact* density (the default on
desktop), the login page meets Level AA; all AAA success criteria are met except 2.5.5 Target Size (Enhanced), which is
a deliberate density-preference trade-off.

Conformance is enforced in CI by a contrast unit test (`internal/web/contrast_test.go`) and an axe-core AAA pass on
every E2E run (`internal/e2e/axe_test.go`). Additional routes will be brought under the same guarantee as they migrate
in subsequent slices.

The relationship graph view at `/graph` (and the `List | Graph` mode toggle on the user, group, and computer list pages)
meets WCAG 2.2 Level AA. An equivalent flat edge table is always rendered below the visual canvas, providing an
AAA-equivalent text alternative for every interaction and relationship the canvas displays. The graph pages are covered
by the same axe-core ratchet (`internal/e2e/axe_graph_test.go`).

## Contributing

Contributions welcome! Please open a Pull Request.

This project uses [Conventional Commits](https://www.conventionalcommits.org/) and formats code with `gofumpt` + `goimports`.

## License

[MIT](LICENSE). The Lufox logo files in `internal/web/static/brand/lufox/` (`lufox_*.svg`) contain trademarks of
Lufox Digital GmbH and are not covered by the MIT licence. The fonts in that directory and the Material Symbols path
data in `internal/web/templates/material_symbols.go` keep their own licences, listed in
[`SOURCES.md`](internal/web/static/brand/lufox/SOURCES.md).
