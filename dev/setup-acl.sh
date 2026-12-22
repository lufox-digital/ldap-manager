#!/bin/bash
# Wait for OpenLDAP to be ready, then apply ACLs granting read access to authenticated users
# (this mimics Active Directory's default behavior where all domain users can read the
# directory) and lift their size limit.

set -e

LDAP_HOST="${1:-ldap://openldap:389}"
MAX_RETRIES=30

echo "Waiting for OpenLDAP at $LDAP_HOST..."
for i in $(seq 1 $MAX_RETRIES); do
    if ldapsearch -x -H "$LDAP_HOST" -b "" -s base namingContexts >/dev/null 2>&1; then
        echo "OpenLDAP is ready."
        break
    fi
    if [[ "$i" = "$MAX_RETRIES" ]]; then
        echo "OpenLDAP not ready after $MAX_RETRIES attempts, giving up."
        exit 1
    fi
    sleep 1
done

# Apply ACL: all authenticated users get read access (like AD default)
echo "Applying ACLs..."
ldapmodify -H "$LDAP_HOST" -D "cn=admin,cn=config" -w config <<'EOF'
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by * none
olcAccess: {1}to * by users read by * none
EOF

echo "ACLs applied successfully."

# Lift the size limit for authenticated users. OpenLDAP's default limit of 500
# entries also caps paged searches, so a list page of the dev directory with
# more than 500 users or groups answered 503. Every user who signs in reads the
# lists with their own bind, so the limit is lifted for all of them, not only
# for cn=readonly. size.soft applies to unpaged searches, size.prtotal to the
# total of a paged search, and size.hard to a limit that a client requests.
# See docs/user-guide/configuration.md#directory-size-limits.
echo "Applying size limits..."
ldapmodify -H "$LDAP_HOST" -D "cn=admin,cn=config" -w config <<'EOF'
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcLimits
olcLimits: users size.soft=unlimited size.hard=unlimited size.prtotal=unlimited
EOF

echo "Size limits applied successfully."
