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
  and answers "busy" (503) if the first has not ended within 8 seconds.
- **Search.** The search box (shown with JavaScript on) looks below the selected entry, or below the base when none is
  selected. The text must be 2 to 64 characters and is matched as a substring against `cn`, `uid`,
  `sAMAccountName`, `displayName`, `mail` and `ou`; characters such as `*` and `(` are plain characters, not
  filter syntax. It lists the first 100 matches as links to their entry view and says when more exist. A search is a
  read like any other: with your own sign-in, one at a time, within 8 seconds.
- **Saved searches.** Under the search box you can save the current search (its base entry and text) under a name,
  run it again with one click and delete it. Each user keeps up to 25, each name up to 64 characters; saving under an
  existing name replaces it. They are stored per user in the same file as the pinned items (`--pinned-path`), hold the
  base and the text only, never a filter, and the search runs again as you, with your current access. With
  `--pinned-path=none` the panel is not shown. Saving works in read-only mode, because it writes the app's own file,
  not the directory.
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

## Not included yet

A search with its own filter and scope (a typed filter would let a yes-or-no answer reveal attributes that the entry
view hides), navigation entries and table views
defined in a configuration file, attribute labels and columns, and opening the tree down to a linked
entry.
