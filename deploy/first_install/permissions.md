# Permissions for each mailbox

These instructions apply to Ponsonby 0.3.0. The
[setup wizard](README.md) sets limits for the installation. Signing in
through Mailcow selects one mailbox. A token carries only the choices that
holder approved for that connection. A second mailbox needs its own sign-in,
app password and approval. A client with both connections can use both.
Choose the connection carefully when giving instructions.

## Check your existing connections

This view is in development. It is unavailable in v0.3.0.

On **Allow access**, choose **Check your existing connections** to open a
new tab. You can also visit `/authorize?view=connections` on your
installation’s HTTPS sign-in host. Bookmark that address before signing in.
Keep the address you see after sign-in private.

Sign in through Mailcow and check the mailbox shown on **Your connections**.
Each entry represents one unexpired session for that mailbox. One app can
have several sessions. **With renewal** counts sessions that have an unused
refresh token. If the approval has expired or changed, the card tells you
to reconnect. A rolling expiry moves when the assistant uses a tool.

Compare each session’s current expiry, renewal and saved permissions.
A saved permission does not guarantee a particular operation will work.
For example, the operator may have narrowed access. To change permissions,
reconnect from the assistant and review **Allow access**.

For each type of notification, the page distinguishes permission from a
registered subscription. An allowed event with no subscription needs a
subscription from your assistant. **Ready** counts subscriptions that have
completed an initial check. **Acknowledged** counts subscriptions with
a recorded delivery receipt. A receipt doesn’t prove the app showed you an
alert. If status is unavailable, check again before subscribing twice.

To withdraw access, choose **Review disconnect** on the intended session.
Check the mailbox and permissions again. **Confirm disconnect** ends
that session, including renewal and new notifications. An alert already
on its way can still arrive. Other sessions and mailboxes keep their access.
If you cannot tell the connections apart, cancel and sign out.

The controls expire within five minutes of starting sign-in. They work
for one review followed by confirmation or cancellation. A change during
review can require a fresh sign-in. Choose **Sign out of Ponsonby** when
you finish. On a shared device, also sign out of Mailcow.

## Connect a mailbox

1. Check the account on **Allow access**. Choose **Open Mailcow app
   passwords**. In the new tab, create a dedicated app password for IMAP.
   Include CalDAV for tasks and appointments. Return to the HTTPS sign-in
   page and paste the password. If Mailcow asks you to sign in again,
   check the account and open **App passwords** in user settings.
2. Select inbox listing, text, search and read status as needed. Listing
   can expose previews even when opening a full message is off. Field
   search uses the offered fields. Searching bodies also requires text
   access. Opening a message leaves its read status alone.
3. If you see **Check folders and calendars**, use it to discover eligible
   resources. If your saved password stopped working, expand **Change
   app password**, enter a replacement and confirm the checkbox. Check
   folders and calendars again before choosing access. Your saved password
   stays in use until you approve.
   This checks metadata and keeps an encrypted pending review until it
   expires or completes. Each check restores eligible saved choices and
   replaces unsaved edits to folders, drafts, calendars and tasks.
4. Choose private folder access, a draft destination and calendar or
   task permissions as needed. A private archive and a drafts folder must
   be distinct. Saving drafts never sends mail. Only Ponsonby-managed
   drafts are available. Deleting tasks or eligible appointments requires
   separate consent. The server checks for edits before deletion, but
   another client can replace an item between that check and deletion.
5. For [notifications](../notifications.md), allow renewal and select each
   alert you want. Task changes require task reading. Appointment changes
   and reminders require appointment details. Subscribe in the intended
   conversation after connecting.
6. Review the choices and select **Allow access**. Refresh the client’s
   tools. Existing sessions gain no new rights. Disconnect an older
   session separately if it should lose access.

Creating a calendar is a separate action in the browser. Read the warning
before confirming it. Server defaults can expose a new empty calendar or
send an advisory. Leave it empty until privacy checks pass. Use a calendar
created by Ponsonby for tasks and keep **Show tasks** enabled there.
Each connection can select **one calendar**. To use a task calendar and a
different appointment calendar, connect the same mailbox twice. Select
one calendar on each connection and grant only the permissions needed there.

## Change an app password

Every mailbox uses the same password control on **Allow access**. On
first connection, enter a dedicated Mailcow app password. On reconnect,
**App password saved** means you can leave **Change app password** closed.
Ponsonby never fills the field with the saved password.

1. On **Allow access**, check the mailbox and expand **Change app password**.
   Choose **Open Mailcow app passwords**. Create a replacement for the
   same mailbox with IMAP and, for tasks or appointments, CalDAV.
2. Return to Ponsonby, enter the new password and check **Replace the
   saved app password when I allow access**.
3. Choose **Check folders and calendars** if you need to refresh the
   available choices. You can do this even if the old password stopped
   working. The new password stays pending during review.
4. Review the permissions and select **Allow access**. Approval replaces
   the credential, disconnects other sessions for this mailbox and
   invalidates its old message references. Finish connecting in the app.
   Other mailboxes stay connected.

If Mailcow rejects the login, Ponsonby reopens the password field empty.
Review your choices again. If Ponsonby cannot reach Mailcow, retry later.
Canceling before approval or failing the login check keeps the saved
credential and existing sessions. Changing what Ponsonby saves does not
revoke a password in Mailcow.

## Reconnect a mailbox

Check the mailbox name and the connection duration on **Allow access**.
After a successful connection, Ponsonby can suggest the same choices
again, even after the access token expires. You still decide what to allow.
Review the suggested notifications and connection length, then click
**Allow access**. To turn off renewal, clear all notification choices and
**Keep this mailbox connected** before approving. This changes the new
connection. Existing connections retain their own approval.

All mailboxes on a multi-mailbox installation use the same inbox controls.
You can grant listing and opening message text independently. To allow
subject search, turn on **List inbox messages** and choose **Search listed
fields** or **Search fields and bodies** under **Search INBOX**. The second
option also requires **Open message text**. Check that the hint includes
subject. Listing, calendar access and notification choices alone grant
no search access. Clearing listing also requires turning off
search and read status changes. Turn off body search before clearing
access to message text.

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

If a saved calendar is missing, check its settings and try **Check folders
and calendars** again. Ponsonby can suggest its alerts once it verifies the
same calendar. If you use **Recheck calendars** on the original mailbox,
review the calendar permissions and alerts again before approving.

Ponsonby saves suggestions with the encrypted consent or account record
when the client exchanges the authorization code. This also works on a
single-mailbox installation that has an encrypted consent record. Older
installations without that record leave these optional choices unchecked.

Ponsonby uses the most recent successful exchange for this mailbox, client
and policy. A refresh never changes those choices. Revoking the associated
session clears its suggestions without choosing an older session.
For the migrated original mailbox, clearing a
permission and approving the change can withdraw access immediately.
If you turn listing or message text back on, only the new connection
receives the restored access. Renewing an older token keeps its limits.
Revocations made before this upgrade may be indistinguishable from expired
sessions in the original mailbox’s record. Check suggestions carefully on
its first reconnect. A suggestion alone never restores access.

### Diagnose inbox search after reconnecting

Use fictional mailboxes and reconnect one at a time.

1. On the final **Allow access** page, note the **Search INBOX** selection
   and whether the hint includes subject. If the selector or subject is
   missing, check the operator's [inbox limits](#existing-installations).
2. Check that the client exchanged the new authorization code. The
   [private OAuth watch](#diagnose-renewal) can confirm the server issued
   a credential. It cannot show which credential the client uses or
   which search choice the holder approved. Select the new connection
   in the client and refresh its tools. An older connection to the
   migrated original mailbox can still list messages after a new approval
   has replaced its search access. Waiting for the old access token to
   expire is insufficient if the client continues renewing that connection.
3. Check for `search_messages`, then run a subject search in `INBOX` with
   a fictional string known to be absent and a limit of one. Omit the
   cursor and date filters. An empty `messages` array is a successful
   page. Search can appear in the client if another folder or search
   field was approved. Its presence alone cannot establish subject
   access in INBOX.
4. If renewal was approved, repeat the same checks after renewal, using
   the same connection. As a separate control, reconnect with **No
   search**, complete the exchange and confirm that listing still works
   if you allowed it. On a two-mailbox installation, repeat the subject
   search on the other mailbox as a comparison.

Ponsonby returns **Inbox unavailable.** for both a refused search and a
search it cannot complete. If the new connection has subject search
approved and the query still fails, investigate the provider separately
with a fictional mailbox. Successful listing can coexist with a failed
search because search makes additional IMAP reads. Share only the selection
category and results. Keep mailbox identifiers, query text, tokens and
private diagnostics out of reports.

### How long a connection lasts

Access tokens last **10 minutes** at most. Check the connection length
on **Allow access** for each mailbox.

- If the app asks for `ponsonby.inbox.interactive` alone, leave **Keep this
  mailbox connected** unchecked for a single ten-minute connection. Select
  it to let the app renew the same access while you’re away. On reconnect,
  Ponsonby preselects it if you chose optional renewal on the last
  successful connection. Check the final review before approving.
- If the app also asks for `offline_access`, **Allow access** includes
  renewal. Choose **Deny** if you do not want that connection. Required
  renewal alone leaves the box unchecked on a later interactive request.

Renewal ends after **30 days without a successful tool call**. The first
period starts when you approve. A successful MCP tool call, including one
the app makes in the background, starts a fresh 30 days for that connection
alone. For example, a search on day 20 moves the deadline to day 50.
Listing the available tools, failed calls and automatic token refreshes
leave the deadline unchanged. At the deadline, sign in and approve again.

Each refresh replaces the refresh token and keeps the mailbox, OAuth
scope and permissions. The app must store and use the refresh token.
Revocation, reuse of a spent token or reaching the server’s credential
limits can require an earlier sign-in.

When the tool list stays the same, an upgrade preserves existing sessions
and their original deadlines. A code approved before that upgrade keeps
the lifetime you saw. If an old consent page is still open, restart sign-in.
Reconnect each mailbox once to choose the new lifetime.

When an upgrade [adds tools](../notifications.md#after-an-upgrade-adds-tools),
each mailbox needs fresh approval. Old access tokens, refresh tokens and
unused codes cannot authorize the new tool list.

A new ten-minute approval does not cancel a previous renewable session.
Revoke the previous refresh token to end that session.

### Diagnose renewal

An operator can watch new OAuth outcomes while the holder reconnects.
Use a private terminal in the installation’s Compose directory. Start the
watch before signing in. This command runs as the reader service user
inside the running container. It does not require a restart.

```sh
docker compose exec -T ponsonby /opt/ponsonby/ponsonby-stage watch-oauth /var/lib/ponsonby 1200
```

1. Wait for `{"watch":"ready"}`. Reconnect **one mailbox at a time**.
   Note the renewal choice on the final **Allow access** page and the time of approval.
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
| `consent` | `scope` describes the first permission page prepared for that role. With `interactive`, check the token event to see whether the holder opted in. |
| `decision` | `approved` means Ponsonby prepared a code. `denied` means it withheld one. The code still needs an exchange. |
| `token` with `grant=authorization_code` | Read `issued`. A client may omit `scope` here and still receive renewable access. `issued=interactive` means access only. Both `issued=interactive_renewable` and `issued=offline_access` include a refresh token. The former keeps the interactive scope alone. |
| `mcp` | `expired` means a signed access token presented to MCP had expired. The HTTP 401 Bearer challenge includes `error="invalid_token"`. The watch leaves the mailbox role unknown. An anonymous challenge does not count. |
| `token` with `grant=refresh_token` | `rotated` means Ponsonby prepared a replacement. `replay_rejected` means reuse of a spent refresh token revoked that session. Other refusals use the OAuth error name. |

The watch reports the requested scope and issued credential independently.
If they differ, keep both categories. A failed client check leaves the
grant and scope unknown. The reader
does not inspect unauthenticated token bodies to classify them. A status
describes the server’s result. It cannot prove delivery or client storage.
The watch covers successful browser transitions, handled token requests
and authenticated expiry challenges. A client can refresh before expiry,
so a rotation can appear without an expiry challenge. Missing events are inconclusive if a request never reached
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

Some older account records lack saved choices. When a record identifies
the exact earlier approval, Ponsonby can recover its notification and
renewal choices from the matching session. If that evidence is missing,
select the choices again. The operator’s limits alone cannot preselect them.
If the encrypted record reaches its size limit, the credential and draft
history take priority over suggestions.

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

Ponsonby can use an existing installed calendar policy as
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

## Design proposals

[Outbox draft discovery](outbox-discovery-proposal.md) describes a proposed
permission and interface for finding drafts in a future release.
