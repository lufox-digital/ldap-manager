# Directory browser

The "Directory" page (`/directory`) shows the directory as a tree that starts at `LDAP_BASE_DN`, and the attributes of
the entry you choose. It only reads. It is also available in [read-only mode](configuration.md#global-read-only-mode).

![Directory browser: the tree open down to an entry and its attributes](../assets/ldap_manager_directory.png)

## What it shows

- **Tree.** Every entry shows its leading RDN (`ou=Users`) and an icon for users, groups, computers, containers and
  other entries. Opening an entry loads its children, once. A container with more than 500 entries lists the first 500
  and says so; the rest is not listed.
- **Attributes.** Choosing an entry shows its DN, its object classes and every attribute the directory returns, with
  multi-valued attributes value by value. Operational attributes (`createTimestamp`, `entryUUID`) are shown where the
  directory returns them. An attribute with more than 200 values (a large group) shows the first 200 and counts the
  rest. On Active Directory the member list of a group shows its first 200 and says that more exist, without a count.
  Values that are no text show their size (`binary, 4 bytes`). Password and secret attributes (`userPassword`,
  `unicodePwd`, `ntPassword`, `sambaNTPassword`, `supplementalCredentials`, the LAPS and BitLocker recovery
  attributes and a few more) never show their value, also where the directory would return it.
- **Copy.** With JavaScript on, in a secure context (HTTPS or localhost), a "Copy" button next to the DN and next to
  each text value puts that text on the clipboard. The button then says "Copied" for two seconds and the status line
  names what was copied. Hidden and binary values have no button. Without clipboard access the buttons are not shown.
- **One read at a time.** A session reads the directory one request at a time: a second request waits for the first
  and answers "busy" (503) if the first has not ended within 8 seconds. A read ends early when the browser closes the
  connection before the answer, for example because you left the page. Behind a reverse proxy this needs a proxy that
  closes its own connection to LDAP Manager then, and LDAP Manager on Windows does not notice it. An HTTP client that
  closes only its sending side gets an empty answer with status 499, and one that leaves after sending a second request
  is not noticed.
- **Search.** The search box (shown with JavaScript on) looks below the selected entry, or below the base when none is
  selected. The text must be 2 to 64 characters and is matched as a substring against `cn`, `uid`,
  `sAMAccountName`, `displayName`, `mail` and `ou`; characters such as `*` and `(` are plain characters, not
  filter syntax. It lists the first 100 matches as links to their entry view and says when more exist. A search is a
  read like any other: with your own sign-in, one at a time, within 8 seconds. A new search, or selecting another entry,
  ends a search that is still running.
- **Search limit.** Each user may run five searches in quick succession, then one every 5 seconds; all sessions of the user
  on one instance of LDAP Manager count together. Each instance counts for itself, so N instances behind a load balancer
  allow a user up to N times as many. A search above the limit does not reach the directory. The page says when to try
  again, and the answer is 429 with a `Retry-After` header.
- **Saved searches.** Under the search box you can save the current search (its base entry and text) under a name,
  run it again with one click and delete it. Each user keeps up to 25, each name up to 64 characters; saving under an
  existing name replaces it. They are stored per user in the same file as the pinned items (`--pinned-path`), hold the
  base and the text only, never a filter, and the search runs again as you, with your current access. With
  `--pinned-path=none` the panel is not shown. Saving works in read-only mode, because it writes the app's own file,
  not the directory.
- **Sort and filter.** With JavaScript, a button above the attribute list sorts the rows by name, A to Z or Z to A, and
  keeps the order of equal names. A filter box narrows the list to the attributes whose name or label contains the
  text, ignoring case; the status line announces the count ("3 of 24 attributes shown."). Without JavaScript the list
  is sorted A to Z and both controls are absent.
- **Labels.** An operator can show a label instead of an attribute name (see [Attribute labels](#attribute-labels)).
- **Address.** `/directory?dn=<DN>` shows the attributes of that entry without JavaScript. The tree starts closed;
  opening it down to that entry is not done yet.

## Keyboard

The tree follows the WAI-ARIA tree pattern and has one tab stop.

| Key                | Effect                                                |
| ------------------ | ----------------------------------------------------- |
| Down, Up           | Next or previous visible entry                        |
| Right              | Open a closed entry, or move to its first child       |
| Left               | Close an open entry, or move to its parent            |
| Home, End          | First or last visible entry                           |
| Enter, Space       | Show the attributes of the entry                      |

## Rights

Everything is read with your own sign-in, never with the service account, so you see what the directory lets your
account read. An entry that does not exist and one you may not read look the same ("This entry does not exist, or your
account may not read it"), and an attribute you may not read is missing from the list. Whether an entry has children is
read from `hasSubordinates`, which Active Directory does not have and OpenLDAP may hide from you; such an entry can be
opened and then reads "No entries below this one". The `dn` parameter must be a valid DN at or below `LDAP_BASE_DN`;
on the two fragment routes anything else is answered with 400 and nothing is read (the page route validates after the
viewer snapshot is loaded). A directory that does not answer within 8 seconds gives a gateway timeout, and one that
rejects your sign-in ends the session.

## Navigation entries

An operator can add entries to the top bar that open a table of the entries matching a filter. The file is read once
at startup from `LDAP_DIRECTORY_VIEWS_FILE`; without the setting there are no entries. A change needs a restart.

```yaml
directory_views:
  - id: printers
    label: Printers
    icon: computer
    base_dn: "ou=Printer,dc=example,dc=com"
    filter: "(objectClass=*)"
    columns:
      - cn
      - description

  - id: field-employees
    label: Field Employees
    icon: user
    base_dn: "ou=FieldEmployees,dc=example,dc=com"
    filter: "(objectClass=person)"
    columns:
      - cn
      - attribute: mail
        label: E-mail
```

| Field     | Meaning                                                                                    |
| --------- | ------------------------------------------------------------------------------------------ |
| `id`      | Required. a-z, 0-9 and `-`, up to 32 characters, unique. Address: `/directory/views/<id>`. |
| `label`   | Required. Text in the top bar and the page title, up to 40 characters.                     |
| `icon`    | Optional: `user`, `group`, `computer` or `container` (default).                            |
| `base_dn` | Required. The search covers this entry and all below; `LDAP_BASE_DN` or below it.          |
| `filter`  | Optional, default `(objectClass=*)`. An LDAP filter of up to 1024 characters.              |
| `columns` | Optional, up to 8, default `cn`. An attribute name, or `attribute` with a `label`.         |

The table lists up to 200 of the matching entries, sorted by name, with a link to each entry in the browser. When more
entries match, the directory chooses which 200 are listed, not the name, and a note says so; a narrower filter shows
the rest. A cell shows up to five values and counts the rest. The search runs with the signed-in user's own bind, so the
table shows what that account may read, within 8 seconds.

If the directory stops the search at a limit before it lists any entry, the page says so and that a narrower filter can
find entries. If the directory reports an error after it has listed entries, the table keeps them and a note says
that it may be incomplete. A lost connection or the 8-second limit still ends the read with an error. On Active
Directory the `member` column is read as its first range only; a cell with more values ends in "more". On other servers
a multi-valued column is read in full before the cell shows its first values, so a very large member list can reach the
8-second limit. When the read of the further values of one entry fails, that entry is missing from the table and the
note says so.

The filter is the operator's own and may be any LDAP filter. The file is trusted; the denylist of secret attributes
still applies: the file is refused if a filter names one of them (`userPassword`, `unicodePwd` and the others listed
above) or a column is one, and a secret value is never shown. The filter check reads attribute names by their
spelling; it does not know an attribute by its OID.

A file that is missing, is no valid YAML, has an unknown field, or breaks a rule above stops the server at startup with
a message such as `directory views file views.yaml: entry 2 (id "field-employees"), field base_dn: must be
dc=example,dc=com or below`. At most 12 entries are accepted.

## Attribute labels

The same file can hold a map from attribute name to the label the entry view shows for it. A file may hold views,
labels or both; without the file the entry view shows the names.

```yaml
attribute_labels:
  serialNumber: Article number
  mail: E-mail address
```

The label replaces the name in the row, and the attribute name stays under it. The rows are ordered by the shown text,
and the filter matches the label and the name. A name is matched without regard to case. A label is 1 to 40
characters without control characters, a name is a plain attribute name (no options such as `;lang-en`), and at most
200 labels are accepted; the server does not start otherwise, with a message that names the label. A label changes the
text of a row only: the values and the list of hidden secret attributes are not affected.

## Not included yet

A search with its own filter and scope (a typed filter would let a yes-or-no answer reveal attributes that the entry
view hides), and opening the tree down to a linked entry. The icon names `printer`, `package` and `users` of the
original request are not accepted for a view because the application has no such icons; the accepted names are
`user`, `group`, `computer` and `container`.
