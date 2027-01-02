# Permissions for each mailbox

These instructions apply to Ponsonby 0.3.2. The
[setup wizard](README.md) sets limits for the installation. Signing in
through Mailcow selects one mailbox. A token carries only the choices that
holder approved for that connection. A second mailbox needs its own sign-in,
app password and approval. A client with both connections can use both.
Choose the connection carefully when giving instructions.

## Check your existing connections

Open the HTTPS sign-in address for your installation. A development
installer routes the home page to **Your connections** when it sets up
or upgrades your project. Use the separate MCP address in your assistant.
On **Allow access**, choose **Check your existing connections** to open a
new tab. You can also visit `/authorize?view=connections` on your
installation’s HTTPS sign-in host. Bookmark that address before signing in.
Keep the address you see after sign-in private.

Sign in through Mailcow and check the mailbox shown on **Your connections**.
Version 0.3.2 shows the number of unexpired sessions and how many have
an unused refresh token. The development version adds the session
details and disconnection controls described below.

Each entry represents one unexpired session for that mailbox. One app can
have several sessions. **With renewal** counts sessions that have an unused
refresh token. If the approval has expired or changed, the card tells you
to reconnect. A rolling expiry moves when the assistant uses a tool.

Compare each session’s current expiry, renewal and saved permissions.
An approved folder or calendar can become unavailable later. To change
permissions, reconnect from the assistant and review **Allow access**.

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
2. Select inbox listing, text, search and read status as needed. Previews
   start off. If you include short previews, listing and field searches can
   expose snippets even when opening a full message is off. Searching
   bodies requires text access. Opening a message leaves its read status alone.
3. Choose **Check folders and calendars** to see eligible private resources.
   If your saved password stopped working, expand **Change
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

### Choose mail folders

Open a folder under **Other mail folders** to see its permissions.
Opening the row grants nothing. For example, you can allow listing and
subject search in Archive and leave Notes off. Notes is an existing IMAP
folder. Ponsonby treats its entries as messages. It cannot create or edit notes.

Select **List messages** in each private folder you want to read or search.
**Read message text** allows opening messages. Search by sender, subject
and date or include message text if you also allow reading it. These choices
apply only to that folder. Closing a row keeps its selections.

### Choose a drafts folder

1. Under **Drafts**, select an eligible existing folder or **Create
   Ponsonby Drafts**. Keep mail permissions off for that folder.
2. Select **Save drafts**, **Reopen drafts** or both. A folder marked
   **Reopen only** cannot accept new drafts. Leave both permissions off
   for no draft access. Selecting a folder alone grants nothing.
3. Select **Allow access**. Creating **Ponsonby Drafts** requires
   **Save drafts**. Checking folders, declining access and reopening
   drafts alone create nothing. The folder stays in Mailcow if you disconnect.

Ponsonby checks the folder identity, privacy and rights. If **Ponsonby
Drafts** already exists and passes these checks, you can select it without
creating another folder. If a previous creation could not be confirmed or Mailcow
cannot verify a destination, connect without draft access or choose a
different verified folder. Check the result in Mailcow before taking any
recovery action. Never delete a folder or retry creation to test ownership.
An earlier draft reference requires the same verified destination.
Selecting another destination leaves old messages in Mailcow.

For a reply, also allow the assistant to open the original message and
see its sender and subject. The assistant can save a reply to the reply
address or include the other visible recipients with reply-all. It can
change the recipients, including Bcc, before saving. Ponsonby never copies
the original Bcc list or sends the draft. Review the addresses in your
drafts folder before sending it yourself.

To [save a forward](../../rust/README.md#forward-a-message-as-an-unsent-draft),
allow opening the original and listing its subject. Supply the recipients
and the text to save. Review the completed draft in your chosen folder.

The review checks up to 12 draft destinations and 12 mail folders.
Previously used draft destinations take priority. New folder discovery
currently supports plain ASCII paths without an ampersand. Creating
**Ponsonby Drafts** requires a personal namespace at the mailbox root.
Shared folders and folders whose privacy cannot be verified stay unavailable.

### Choose a calendar

Creating a calendar is a separate action in the browser. Read the warning
before confirming it. Server defaults can expose a new empty calendar or
send an advisory. Leave it empty until privacy checks pass. Use a calendar
created by Ponsonby for tasks and keep **Show tasks** enabled there.
Each connection can select **one calendar**. To use a task calendar and a
different appointment calendar, connect the same mailbox twice. Select
one calendar on each connection and grant only the permissions needed there.

## Check chat compatibility

In the development version, review three new tools once per existing
connection. Keep using the same app. On **Allow access**, review the
mailbox and your previous choices. After approval, [refresh the app’s tool
list](https://developers.openai.com/plugins/deploy/connect-chatgpt#refresh-metadata).
Set up your notification subscriptions and pairing again.

Ask the assistant to run `check_client_capabilities`. You can do this
without granting draft access. Opening the card checks browser settings
without prompting for a passkey. The card does not send the result to
the assistant. Use only fictional data because the app can sometimes
read the card it displays.

The headline explains the first problem. Check the rows for other limits.

- **Allowed** lets you try. **Blocked** means the chat prevents that operation.
- **Unknown** means the card couldn’t confirm permission. If the browser
  offers no way to check in advance, you can still try the fictional
  example. Your browser decides when you press the button. If the browser
  offers a check but it fails or gives no clear answer, the card keeps
  that operation off. You can still use the browser test.
- Verification needs a secure connection, a matching card address and a
  browser that can check the signature and confirm your button press.
  **Enclosing site** can show `https://chatgpt.com`,
  `https://skybridge.oaistatic.com` or **Same as card address**.
  These describe how the app displays the card. Your device can still
  decline the request.
- If **Enclosing site** says **Unexpected**, use the browser test.
  To investigate, choose **Reveal enclosing site** if available.
  The card shows the web address around it, including any nonstandard
  port, without the page path or query. This address may be private.
  Choose **Hide enclosing site** before sharing a screenshot. Leaving
  the page or switching to another tab also clears the revealed text.
  The card keeps this check local. Revealing the site never enables
  passkeys.
- **Hidden** means the browser didn't provide an address to reveal.
  Use the browser test.
- **Create test passkey** in chat needs support for both creation and
  verification. When the browser can report permissions, both must say
  **Allowed**.
  **Verify website passkey** can work without registration in chat if your
  [operator enables it](../../setup/README.md#chatgpt-passkey-tests).
  Some browsers restrict passkeys to the site that created them.

### Try a fictional approval

If you see the old four-row card, refresh the app’s tool list and ask for a
new check. If the buttons are missing, choose **Open the browser test in a
new tab**. If you see no card, open **Your connections** on your sign-in site
and choose **Try a fictional passkey approval in a new tab**. The same test
is at `/authorize?view=passkey-test` on that site. It needs no sign-in.

1. Review **Saturday at the marina**. All addresses and text are fictional.
   The test can’t open a mailbox, approve a real message or send mail.
2. Choose **Create test passkey** on the card or website. Verify the site
   and test name on your device. This creates a real test credential that
   your password manager may sync.
3. Within five minutes, choose **Approve test email** where you started,
   or follow the steps below to use the website key in chat. Look for
   **Test approval verified. No email was sent.**
4. After either test, remove only the matching **Ponsonby test** entry from
   your password manager. Do this even if you canceled after saving the key.
   Closing the test cannot remove a saved passkey.

The card shows when it’s waiting for your device and when it’s checking
the response. Each step has up to 60 seconds within the five-minute test.
Choose **End test** to stop waiting. If a step times out, open a new
card or use the browser test. A saved key alone doesn’t confirm approval.

#### Use the website test key in chat

First check that the card shows **Verify website passkey**. Open the
browser test from the card and create a fresh test passkey there.
Under **Try this key in chat**, before approving on the website,
choose **Copy test details** or copy the contents of **Website test details**.
Paste directly into the matching box in the card. Keep these details out
of chat messages. They contain public verification data for this test.
Your private key stays in your password manager. Completing the website
test clears the details. You need a fresh test key to try again in chat.

Review the example in the card, choose **Verify website passkey** and
verify on your device. If the browser refuses, finish on the sign-in site
instead. A successful website test only confirms support in that browser
tab. Leave the browser’s privacy settings in place.

If no prompt appears, check the message in the card. The browser may
refuse the request, interrupt it or refuse the site. If the returned site
details do not match the card, the test ends. You can finish in the
browser tab instead.
Share only the result, never the test details.

### Review a send request

This development feature requires an
[installation with approved sending](approved-sending.md). Saving a draft
never sends it. Only a mailbox holder can authorize delivery.

1. Open **Your connections** on the Ponsonby sign-in site. Sign in through
   Mailcow and choose **Manage mailbox passkey**. Check the address and
   [set up your passkey](passkey-enrollment.md). The fictional compatibility
   test cannot enroll this key.
2. Connect or reconnect the assistant. Use an app password that allows SMTP
   as well as the mailbox services you need. Choose **Check folders and calendars**,
   select a draft folder and allow both saving and reopening drafts.
3. Select **Allow send requests** and **Allow approved sends**. The second
   choice permits Ponsonby to use your saved app password to submit a message
   after your approval. If offered, **Save a copy in Sent** adds a private
   copy including Bcc in the folder shown. All three choices start off.
   Checking folders again clears them. Choose **Allow access** to finish.
4. Ask the assistant to request review of a saved plain-text draft.
   It uses `request_send_draft` with the reference and expected revision.
   Choose **Approve in browser** on the card. **Keep the link private.**
   Anyone with the unused link can read the entire draft, including Bcc.
   It expires in five minutes or when the current access token expires,
   whichever comes first. Never paste it into a chat.
5. On the Ponsonby site, choose **Review the draft**. You can open it once
   without signing in again. Check the sender, all recipients, subject,
   message and any reply headers. To send, check the confirmation box and
   choose **Send this message**. To refuse, choose **Decline**. Either
   decision requires your enrolled passkey. You can also let the link expire.

If Ponsonby couldn’t open the draft, that preview attempt sent no email.
A review can stop opening after the link expires or is used, after the
app renews or loses its access, or after the draft changes. If you were
only opening the preview and haven’t approved a send for that draft,
return to chat and ask for a new review of the same saved draft. A pending
request can block a fresh review until it expires. If you already
approved a send or are unsure, check the outcome first.

The website reports Mailcow acceptance and any Sent copy separately.
Acceptance does not guarantee final delivery. Ponsonby keeps the draft.
If a receipt is missing or uncertain, ask your mail administrator to check
the outcome. Do not resend or make another draft to get around the block.
If only the copy failed, the message was still accepted.

The assistant cannot decide for you. The catalog reserves
`decide_send_draft`, but the installed service only accepts a signed
decision on the website. If a client cannot display the card, use a
compatible client or send through Mailcow yourself.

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
subject search, turn on **List inbox messages** and choose **Sender, subject
and date** or **Also search message text** under **Search** in **Inbox**.
The second option also requires **Open message text**. Listing, calendar access and notification choices alone grant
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

**Check folders and calendars** loads saved choices for resources the
server can still verify. If you skip this step, the new connection gets
only the inbox permissions you select. Review the choices before approving.
A changed password or an unavailable resource can leave a choice blank.

Ponsonby saves suggestions when the client exchanges the authorization
code. It uses the most recent successful exchange for this mailbox, client
and policy. Refreshing a token leaves those choices unchanged. Revoking
the associated session clears its suggestions. An older connection can
keep its own permissions until you revoke it or it expires.

### Diagnose inbox search after reconnecting

Use fictional mailboxes and reconnect one at a time.

1. On the final **Allow access** page, check the **Search** choices in
   **Inbox**. If the selector or subject option is
   missing, verify that you enabled listing and completed the [upgrade](#existing-installations).
2. Check that the client exchanged the new authorization code. The
   [private OAuth watch](#diagnose-renewal) can confirm the server issued
   a credential. It cannot show which credential the client uses or
   which search choice the holder approved. Select the new connection
   in the client and refresh its tools. An older connection has its own permissions.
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

The first activation of mailbox-owner sign-in ends every earlier connection. Reconnect each
mailbox and review its choices. A normal restart after activation keeps
the approved session deadlines.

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

Use the [upgrade and recovery guide](../../setup/README.md#upgrade-to-v032-over-ssh).
Keep the original enrollment, keys, grants, draft ledgers and both task
volumes. Do not repeat first installation.

Upgrading from 0.3.1 keeps existing approvals. Reconnect from the assistant
to change permissions. The upgrade alone does not prompt you to sign in.

The operator must confirm that every active Mailcow
mailbox can sign in. The installer verifies a stopped backup and then
activates mailbox-owner sign-in. On first activation only, this ends all
existing sessions, unused codes and pending approvals, including those for
the first mailbox. After first activation, follow these steps.

1. Reconnect each mailbox separately from your assistant. Check its
   identity and supply a dedicated app password if asked.
2. Choose **Check folders and calendars**. Review access to your own
   inbox, private folders, drafts, calendar and tasks. Older operator
   settings and folder lists no longer grant or limit these choices.
   Calendar features require a verified DAV configuration. Tasks and
   writes require the paired storage volumes.
3. Select the same verified draft destination to reopen an existing
   Ponsonby draft. Check a known reference before changing destinations.
4. Reconnect other apps separately. Check alerts and subscribe again
   where required. Previous approvals cannot be renewed.

## Design proposals

[Outbox draft discovery](outbox-discovery-proposal.md) describes a proposed
permission and interface for finding drafts in a future release.
