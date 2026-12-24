# Permissions for each mailbox

These instructions apply to the development source after rc.3. The
[setup wizard](README.md) sets limits for the installation. Signing in
through Mailcow selects one mailbox. A token carries only the choices that
holder approved for that connection. A second mailbox needs its own sign-in,
app password and approval. A client with both connections can use both.
Choose the connection carefully when giving instructions.

## Connect a mailbox

1. Check the account on **Allow access**. Use a dedicated Mailcow app
   password for IMAP. Include CalDAV for tasks and appointments. Enter
   it only on the HTTPS sign-in page.
2. Select inbox listing, text, search and read status as needed. Listing
   can expose previews even when opening a full message is off. Field
   search uses the offered fields. Searching bodies also requires text
   access. Opening a message leaves its read status alone.
3. If you see **Check folders and calendars**, use it to discover eligible
   resources.
   This checks metadata and keeps an encrypted pending review until it
   expires or completes. Each check restores eligible saved choices and
   replaces unsaved edits to folders, drafts, calendars and tasks.
4. Choose private folder access, a draft destination and calendar or
   task permissions as needed. A private archive and a drafts folder must
   be distinct. Saving drafts never sends mail. Only Ponsonby-managed
   drafts are available. Deleting tasks or eligible appointments requires
   separate consent. The server checks for edits before deletion, but
   another client can replace an item between that check and deletion.
5. Review the choices and select **Allow access**. Refresh the client’s
   tools. Existing sessions gain no new rights. Disconnect an older
   session separately if it should lose access.

Creating a calendar is a separate action in the browser. Read the warning
before confirming it. Server defaults can expose a new empty calendar or
send an advisory. Leave it empty until privacy checks pass. Use a calendar
created by Ponsonby for tasks and keep **Show tasks** enabled there.
Each connection can select **one calendar**. To use a task calendar and a
different appointment calendar, connect the same mailbox twice. Select
one calendar on each connection and grant only the permissions needed there.

## Reconnect a mailbox

Check the mailbox name and the connection duration on **Allow access**.
After a successful connection, Ponsonby can suggest the same choices
again, even after the access token expires. You still decide what to allow.
All mailboxes on a multi-mailbox installation use the same inbox controls.
You can grant listing and opening message text independently. Clearing
listing also requires turning off search and read status changes. Turn off
body search before clearing access to message text.

**Permanent deletion** always starts unchecked. Look for **Previously
granted** beside each separate permission for tasks or appointments.
The reminder names the verified calendar. Check the box again only if
you want that permission on this connection. The reminder describes an
earlier approval. It does not tell you which older sessions are still active.
Some older records lack deletion history. Ponsonby omits the reminder
when it cannot verify that approval.

For a new installation or an additional mailbox, **Check folders and
calendars** loads saved choices for resources the server can still verify.
If you skip this step, the new connection gets only the inbox permissions
you select. The original mailbox of a migrated installation shows eligible
folders, draft destinations and calendar choices directly on **Allow access**.
Review all choices before approving. A changed policy, a replacement
app password or an unavailable resource can leave a choice blank.

Ponsonby saves suggestions with the encrypted account record when the
client exchanges the authorization code. It uses the most recent successful
exchange for this mailbox, client and policy. A refresh never changes those
choices. Revoking the associated session clears its suggestions without
choosing an older session. For the migrated original mailbox, clearing a
permission and approving the change can withdraw access immediately.
If you turn listing or message text back on, only the new connection
receives the restored access. Renewing an older token keeps its limits.
Revocations made before this upgrade may be indistinguishable from expired
sessions in the original mailbox’s record. Check suggestions carefully on
its first reconnect. A suggestion alone never restores access.

### How long a connection lasts

Access tokens last **10 minutes**. The MCP challenge and protected resource
metadata advertise `ponsonby.inbox.interactive` and `offline_access` for
browser sign-in. When the app requests both and you approve, it can renew
access for up to **30 days** from that approval. Each renewal replaces the
refresh token. Reusing an old one can end the connection.

An app that only requests interactive access needs another sign-in after
10 minutes. Updating Ponsonby cannot add renewal to an existing session.
Refresh the app’s discovery settings and reconnect each mailbox once.
If **Allow access** still says **10 minutes**, the app did not request
renewal. Check its OAuth scope settings before signing in again.

### Diagnose renewal

An operator can watch new OAuth outcomes while the holder reconnects.
Use a private terminal in the installation’s Compose directory. Start the
watch before signing in. This command runs as the reader service user
inside the running container. It does not require a restart.

```sh
docker compose exec -T ponsonby /opt/ponsonby/ponsonby-stage watch-oauth /var/lib/ponsonby 1200
```

1. Wait for `{"watch":"ready"}`. Reconnect **one mailbox at a time**.
   Note the duration on **Allow access** and the time of approval.
2. Use a permitted tool once, then use it again after the first ten
   minutes without reconnecting. A client may also refresh earlier.
3. Check the JSON lines in order. Each `utc` value is the local
   observation time in Unix seconds.
   The watch covers the whole installation. `original` means the original
   enrolled mailbox. `account` covers every other mailbox and all mailboxes
   on new multi-mailbox installations. `unknown` means no verified role
   is available. Concurrent flows cannot be matched reliably.

| Stage | What to check |
| --- | --- |
| `authorize` | `scope` is the validated scope the client requested at sign-in. |
| `consent` | `scope` describes the first permission page prepared for that role. `offline_access` offers renewal. `interactive` lasts ten minutes. |
| `decision` | `approved` means Ponsonby prepared a code. `denied` means it withheld one. The code still needs an exchange. |
| `token` with `grant=authorization_code` | Read `issued`. A client may omit `scope` here and still receive renewable access. Only `issued=offline_access` means the response included a refresh token. |
| `token` with `grant=refresh_token` | `rotated` means Ponsonby prepared a replacement. `replay_rejected` means reuse of a spent refresh token revoked that session. Other refusals use the OAuth error name. |

The watch reports the requested scope and issued credential independently.
If they differ, keep both categories. A failed client check leaves the
grant and scope unknown. The reader
does not inspect unauthenticated token bodies to classify them. A status
describes the server’s result. It cannot prove delivery or client storage.
Only successful browser transitions and handled token requests are
reported. Missing events are inconclusive if a request never reached
the handler, the watch ended or the observer was busy. Ponsonby skips
observations when it cannot send them immediately. An event in flight
can arrive just after a watch starts. Wait for the ready line before
starting the test and avoid overlapping sign-ins. The local service
account is trusted. Processes with that account’s privileges can also
write to the socket, so use this watch for troubleshooting only.

The watch accepts 1 to 1200 seconds and ends after at most 128 events.
The final line reports `timeout`, `limit` or `stopped` (SIGINT or SIGTERM).
A disconnected terminal can leave the command running until its deadline.
Only one watch can own the private `sessions/oauth-watch.sock` socket.
Normal shutdown removes it. After a forced exit, confirm the observer is
gone and the entry is its stale socket before removing only that socket.
Never clear the sessions directory.

There is no event history, general access logging or public diagnostics
route. Events contain only the time, stage, status, role, grant type,
scope category, issuance category and outcome. Even those can reveal
activity times. Keep terminal output private and share only the categories
needed for the investigation. Never collect headers, tokens or request bodies.

## Existing installations

Keep the existing enrollment. Do not repeat the first-install wizard.
Before changing versions, stop the stack and take an offline backup of the
complete installation, including sessions, credentials, grants, configuration
and both task volumes. Keep the previous image and Compose files.
Older builds may reject the updated encrypted consent records. Restore
a consistent set for offline rollback. A stale backup can revive old grants
and sessions. Review access before reconnecting clients.

Older additional accounts have no saved suggestions. Select their choices
on the first reconnect after upgrading. Ponsonby does not infer a preference
from old sessions or the operator’s limits. If the encrypted record reaches
its size limit, the credential and draft history take priority over suggestions.

The operator’s inbox limits apply to all accounts. An image upgrade keeps
these limits. Check `owner inbox-access --status` for `searchFields` and
`fullTextSearch`. Missing fields mean that form of search is off. Check
`owner inbox-read-state status` for `readState`. These commands report
the limits. The installed owner profile has no command to raise them.
Leave disabled options off during an upgrade. Never edit the grant files directly.

A migrated original mailbox retains its original folder choices.
Additional accounts do not inherit its folders or its consent.
To offer private IMAP folders to other accounts, install a private
service-owned file at
`config/account-mail-policy.json` in the configuration volume. For example

```json
{
  "version": 1,
  "folders": [{
    "key": "archive",
    "path": "Archive",
    "listFields": ["from", "subject", "receivedAt", "read"],
    "plainTextBody": true,
    "searchFields": ["from", "subject", "receivedAt"],
    "fullTextSearch": true
  }],
  "drafts": {"folders": ["Drafts"], "read": true, "write": true}
}
```

Paths are resolved inside each signed-in account. Use existing private
folders that retain drafts without sending them. Without this file, these
additional folder options stay off. Preserve `sessions/account-outboxes`
with the sessions database. If draft history is missing, private folder
access can stop. Restore that history before granting access again.

The development server can use an existing installed calendar policy as
the ceiling for additional accounts. An explicit service-owned
`config/account-calendars.json` takes precedence. Verify unlimited DAV
history on the server before setting `davHistoryDays` to zero. For example,
to offer just availability and appointment details

```json
{
  "version": 1,
  "zone": "UTC",
  "davHistoryDays": 0,
  "availability": true,
  "details": true,
  "location": false,
  "write": false,
  "allowCreation": false,
  "taskRead": false,
  "taskWrite": false,
  "taskDelete": false
}
```

Appointment writes, calendar creation and tasks also require the matching
`storeId` and both private `task-state` and `task-anchor` volumes.
Reuse the existing pair and its identifier if present. Never initialize
over an existing store or replace only one volume. For an installation
without either store, mount two distinct empty directories owned by the
service with mode 0700 under the installation root. With the stack stopped,
use the reviewed image and the service identity to run
`ponsonby-stage owner-installed /var/lib/ponsonby initialize-account-calendar-storage`
once. Supply the returned `storeId` in the policy. Keep configuration files
private to the service and read-only at runtime. Mount both volumes writable
by the reader. The setup wizard handles these steps on new installations.

Restart with the reviewed configuration. Verify local and route diagnostics,
then reconnect with a fictional account. Check the offered choices and
the resulting tools. A successful diagnostic alone cannot prove consent,
IMAP authentication or calendar eligibility.
