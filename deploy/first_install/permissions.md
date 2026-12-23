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
3. Choose **Check folders and calendars** to discover eligible resources.
   This checks metadata and keeps an encrypted pending review until it
   expires or completes. Rechecking resets the additional choices.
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

## Existing installations

Keep the existing enrollment. Do not repeat the first-install wizard.
Before changing versions, stop the stack and take an offline backup of the
complete installation, including sessions, credentials, grants, configuration
and both task volumes. Keep the previous image and Compose files. Restore
a consistent set for offline rollback. A stale backup can revive old grants
and sessions. Review access before reconnecting clients.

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
