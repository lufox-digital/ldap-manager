# AGENTS.md — docs/

<!-- Managed by agent: keep sections & order; edit content, not structure. Last updated: 2026-02-22 -->

## Overview

Documentation and AI agent instructions for working with this codebase.

## Creating and Updating Screenshots

Screenshots are stored in `docs/assets/` and referenced in `README.md`. Follow these steps to create or update screenshots.

### Prerequisites

1. **Start the development environment:**

   ```bash
   docker compose --profile dev up -d   # OpenLDAP, phpLDAPadmin, nginx
   make dev                             # the app, on the host
   ```

2. **Wait for services to be healthy:**

   ```bash
   docker compose --profile dev ps  # Check that ldap-server is healthy
   ```

3. **Note the application port:** `make dev` serves on port 3000; `PORT` overrides it. nginx also proxies it on
   <https://localhost:8443>.

### Setting Up Realistic Test Data

**Note:** The development LDAP server is seeded from `dev/seed.ldif`: the users `admin`, `jdoe` and `jsmith` under
`ou=People` and the groups `admins` and `developers`. That is too little for screenshots, so add the data below;
`ldapadd -c` skips the entries the seed already created (`ou=Groups`, `cn=developers`). The groups reuse the seeded
`jsmith` instead of adding a second one: the login looks users up by `uid` and rejects a name that exists twice. Check
what exists:

```bash
docker exec ldap-server ldapsearch -x -H ldap://localhost \
  -D "cn=admin,dc=example,dc=local" -w admin \
  -b "dc=example,dc=local" "(uid=*)" dn
```

The seeded password is `password` for every user except `admin`, whose password is `admin`.

Add realistic test data for better screenshots:

#### 1. Create Users OU and Users

```bash
cat << 'LDIF' | docker exec -i ldap-server ldapadd -c -x -H ldap://localhost \
  -D "cn=admin,dc=example,dc=local" -w admin
dn: ou=Users,dc=example,dc=local
objectClass: organizationalUnit
ou: Users

dn: uid=mmueller,ou=Users,dc=example,dc=local
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
cn: Maria Mueller
sn: Mueller
givenName: Maria
uid: mmueller
mail: maria.mueller@example.com
userPassword: password

dn: uid=tschneider,ou=Users,dc=example,dc=local
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
cn: Thomas Schneider
sn: Schneider
givenName: Thomas
uid: tschneider
mail: thomas.schneider@example.com
userPassword: password

dn: uid=aweber,ou=Users,dc=example,dc=local
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
cn: Anna Weber
sn: Weber
givenName: Anna
uid: aweber
mail: anna.weber@example.com
userPassword: password

dn: uid=pfischer,ou=Users,dc=example,dc=local
objectClass: inetOrgPerson
objectClass: organizationalPerson
objectClass: person
cn: Peter Fischer
sn: Fischer
givenName: Peter
uid: pfischer
mail: peter.fischer@example.com
userPassword: password
LDIF
```

#### 2. Create Groups OU and Groups

**Important:** Use `groupOfNames` objectClass (not `posixGroup`) - the `simple-ldap-go` library filters on `(|(objectClass=group)(objectClass=groupOfNames))`.

```bash
cat << 'LDIF' | docker exec -i ldap-server ldapadd -c -x -H ldap://localhost \
  -D "cn=admin,dc=example,dc=local" -w admin
dn: ou=Groups,dc=example,dc=local
objectClass: organizationalUnit
ou: Groups

dn: cn=developers,ou=Groups,dc=example,dc=local
objectClass: groupOfNames
cn: developers
description: Development Team
member: uid=jsmith,ou=People,dc=example,dc=local
member: uid=mmueller,ou=Users,dc=example,dc=local
member: uid=tschneider,ou=Users,dc=example,dc=local

dn: cn=operations,ou=Groups,dc=example,dc=local
objectClass: groupOfNames
cn: operations
description: Operations Team
member: uid=pfischer,ou=Users,dc=example,dc=local
member: uid=aweber,ou=Users,dc=example,dc=local

dn: cn=administrators,ou=Groups,dc=example,dc=local
objectClass: groupOfNames
cn: administrators
description: System Administrators
member: uid=jsmith,ou=People,dc=example,dc=local
member: uid=aweber,ou=Users,dc=example,dc=local
LDIF
```

#### 3. Wait for Cache Refresh

The LDAP Manager caches data with a 30-second refresh interval:

```bash
sleep 35
```

### Taking Screenshots

Use Playwright MCP or browser automation to capture screenshots:

1. **Navigate to the application** (typically `http://localhost:3000`)

2. **Login** as the seeded administrator:
   - Username: `admin`
   - Password: `admin` <!-- pragma: allowlist secret -->

3. **Capture required screenshots:**

   | Screenshot                      | URL Path                                              | Description                    |
   | ------------------------------- | ----------------------------------------------------- | ------------------------------ |
   | `ldap_manager_users.png`        | `/users`                                              | Users list showing all users   |
   | `ldap_manager_user_detail.png`  | `/users/uid=jsmith,ou=People,dc=example,dc=local`     | User detail page               |
   | `ldap_manager_groups.png`       | `/groups`                                             | Groups list showing all groups |
   | `ldap_manager_group_detail.png` | `/groups/cn=developers,ou=Groups,dc=example,dc=local` | Group detail with members      |
   | `ldap_manager_directory.png`    | `/directory`                                          | Directory tree, `uid=mmueller` |

   For `ldap_manager_directory.png`, first add the users of step 1 of the seed data above, then use a viewport at
   least 1100 px wide. Open `/directory` and click the label text of the tree row `dc=example,dc=local` (not its
   arrow), so that the row has focus: its `aria-label` is the base DN `dc=example,dc=local` and
   `document.activeElement` is that row. Then do these steps in order:

   1. Press `ArrowRight` to open `dc=example,dc=local`, and wait until its child entries appear below it.
   2. Press `ArrowDown` until the focused row's `aria-label` is `ou=Users`, press `ArrowRight`, and wait until its
      child entries appear below it.
   3. Press `ArrowDown` until the focused row's `aria-label` is `uid=mmueller`, then press `Enter`, and wait until
      the `h2` heading `uid=mmueller` and the attribute table appear next to the tree.

   Capture the visible viewport with `uid=mmueller` still selected.

4. **Save screenshots to** `docs/assets/`

### Updating README.md

After capturing screenshots, ensure `README.md` references them correctly:

```markdown
## Screenshots

<img src="./docs/assets/ldap_manager_users.png" height="256" align="left" alt="LDAP Manager - Users List">
<img src="./docs/assets/ldap_manager_user_detail.png" height="256" align="left" alt="LDAP Manager - User Detail">
<br clear="all">
<img src="./docs/assets/ldap_manager_groups.png" height="256" align="left" alt="LDAP Manager - Groups List">
<img src="./docs/assets/ldap_manager_group_detail.png" height="256" align="left" alt="LDAP Manager - Group Detail">
<br clear="all">
```

### Troubleshooting

#### Groups not showing in UI

- Verify groups use `objectClass: groupOfNames` (not `posixGroup`)
- Wait for cache refresh (30 seconds)
- Check LDAP directly: `docker exec ldap-server ldapsearch -x -H ldap://localhost -D "cn=admin,dc=example,dc=local"
  -w admin -b "ou=Groups,dc=example,dc=local" "(objectClass=groupOfNames)"`

#### User group memberships not showing

- The development OpenLDAP has no `memberOf` overlay, so user and computer entries carry no `memberOf` values
- User and computer detail pages, the relationship graph and the `/users?memberOf=` filter read the groups' member
  lists and are not affected
- If a group is still missing, check that its `member` attribute names the entry's full DN

#### Port conflicts

- If port 3000 is in use, start the app with `PORT=3001 make dev`

### Cleanup

After taking screenshots:

```bash
docker compose --profile dev down
```

## Setup

No special setup beyond the root-level dev environment. See root `README.md`.

## Build & Tests

```bash
# Verify documentation renders correctly
# Screenshots are in docs/assets/ - use Playwright MCP to capture
docker compose --profile dev up -d   # Start dev environment
docker compose --profile dev down    # Cleanup after screenshots
```

## Security

- Never include real credentials, passwords, or tokens in documentation or screenshots
- Use test data with generic passwords (e.g., `password`) for screenshots
- Redact sensitive information from example LDAP queries

## Code Style

- Follow existing patterns in the codebase
- Use conventional commits for commit messages
- Run `make check` before committing to ensure tests pass

## PR & Commit Checklist

- [ ] Screenshots are current and match the UI
- [ ] All example commands are tested and working
- [ ] No real credentials in documentation
- [ ] Image references in README.md point to correct paths

## Examples

### Taking screenshots

See "Creating and Updating Screenshots" section above for the complete workflow.

### Good: Referencing screenshots

```markdown
<img src="./docs/assets/ldap_manager_users.png" height="256" alt="Users List">
```

### Bad: Missing alt text or wrong paths

```markdown
![](screenshots/users.png) <!-- Wrong path, no alt text -->
```

## When stuck

1. **Screenshots not loading**: Check file paths in `docs/assets/` and README references
2. **LDAP data missing**: Verify dev LDAP server has test data seeded
3. **Groups not showing**: Ensure `objectClass: groupOfNames` (not `posixGroup`)
4. **Port conflicts**: Start the app on another port with `PORT=3001 make dev`
5. **Cache issues**: Wait 35 seconds for LDAP cache refresh after data changes
