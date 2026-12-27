# SPDX-License-Identifier: AGPL-3.0-only
"""Static, script-free pages served only by the temporary loopback wizard."""

from html import escape
from pathlib import Path

from .enrollment import CALLBACK

STYLE = (Path(__file__).resolve().parents[2] /
         "rust/mcp/src/http/dispatch/browser/page.css").read_text(encoding="utf-8") + """
form { display:block }
fieldset { margin:1.4rem 0; min-width:0; padding:1rem; border:1px solid #adbfb7; border-radius:.65rem }
legend { font-size:1.12rem; font-weight:650 }
label { display:block; margin-bottom:.95rem; font-weight:600 }
input:not([type=checkbox]) { margin-top:.3rem; padding:.7rem; font:inherit; width:100%;
  box-sizing:border-box; border:1px solid #59786a; border-radius:.45rem; color:inherit }
input:focus-visible { outline:.2rem solid #1b65ba; outline-offset:.15rem }
input[type=checkbox] { margin:0 .5rem 0 0; width:1rem; height:1rem; accent-color:#165740 }
small { display:block; color:#395849; font-weight:400; margin-top:.3rem }
button { width:100% }
code { font-size:.94rem; user-select:all }
[role=alert] { color:#802918; padding:.75rem; background:#fff1eb; border-radius:.5rem }
"""


def page(title, content):
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Ponsonby</title><style>{STYLE}</style></head>
<body><main><header>Ponsonby / First installation</header>
<h1>{title}</h1>{content}</main></body></html>"""


def unlock():
    return page("Set up this server", """
<p>Use the one-time code in the terminal where you started the installer.
Keep that terminal open until setup finishes.</p>
<form method="post" action="/unlock" autocomplete="off">
<label>Setup code<input type="password" name="code" required autocomplete="off"></label>
<button value="allow">Continue</button></form>""")


def registration(host, client, token, message=""):
    notice = f'<p role="alert">{escape(message)}</p>' if message else ""
    issuer, mcp = escape(host.issuer), escape(host.mcp)
    return page("Connect a Mailcow server", f"""
{notice}<p>Each person signs in through Mailcow, then chooses what their
assistant may do with that mailbox. These limits grant no access by themselves.</p>
<form method="post" action="/install" autocomplete="off">
<input type="hidden" name="token" value="{token}">
<fieldset><legend>1. Register Ponsonby in Mailcow</legend>
<p>In Mailcow, add an OAuth client with this exact redirect URI.</p>
<dl><dt>Mailcow redirect URI</dt><dd><code>https://{issuer}/callback</code></dd></dl>
<label>Mailcow server name<input name="mailcow" placeholder="mail.example.org" required
autocapitalize="none" spellcheck="false"><small>Use the DNS name on its HTTPS and IMAP certificates.</small></label>
<label>Mailcow OAuth client ID<input name="client_id" required spellcheck="false"></label>
<label>Mailcow OAuth client secret<input name="client_secret" type="password" required autocomplete="off"></label>
</fieldset>
<fieldset><legend>2. Set inbox permission limits</legend>
<p>Choose which permissions people may grant when they connect. All options start off.
The assistant’s provider can receive data returned by its tools.</p>
<label><input type="checkbox" name="listing">List messages
<small>Includes message references, sender, subject, received time and read state.</small></label>
<label><input type="checkbox" name="body">Read message text
<small>Includes readable text extracted from HTML. No attachments.</small></label>
</fieldset>
<fieldset><legend>3. Inbox search and read status</legend>
<p>Each option requires listing. Searching bodies also requires message text.</p>
<label><input type="checkbox" name="preview">Include short message previews when listing the inbox</label>
<label><input type="checkbox" name="search">Search sender, subject, received date and any enabled previews</label>
<label><input type="checkbox" name="full_text">Search message bodies</label>
<label><input type="checkbox" name="read_state">Mark messages as read or unread</label>
</fieldset>
<fieldset><legend>4. Private folders and drafts</legend>
<p>Use the exact IMAP paths on this server. Each person can choose from the
private folders Ponsonby verifies in their own mailbox.</p>
<label><input type="checkbox" name="archive">Offer archive access
<small>Allows listing, reading and searching, including full text. The mailbox holder chooses the level.</small></label>
<label>Archive folder<input name="archive_path" value="Archive" maxlength="255" spellcheck="false"></label>
<label><input type="checkbox" name="draft_read">Open drafts managed by Ponsonby</label>
<label><input type="checkbox" name="draft_write">Save drafts without sending</label>
<label>Draft folder<input name="draft_path" value="Drafts" maxlength="255" spellcheck="false"></label>
</fieldset>
<fieldset><legend>5. Private calendar and tasks</legend>
<p>Ponsonby checks a calendar’s ownership and sharing settings before offering it.
SOGo may return complete events to the server even for availability checks.</p>
<label>Calendar time zone<input name="zone" value="UTC" maxlength="255" spellcheck="false">
<small>Use an IANA name such as America/Los_Angeles.</small></label>
<label><input type="checkbox" name="history_unlimited">I verified that SOGo has no DAV history cutoff
<small>Required for calendar and task access. Missing history can make a busy time look free.</small></label>
<label><input type="checkbox" name="availability">Check busy times</label>
<label><input type="checkbox" name="details">Read appointments</label>
<label><input type="checkbox" name="location">Read locations with appointments</label>
<label><input type="checkbox" name="calendar_write">Save and edit appointments
<small>Requires reading appointments. Offers permanent deletion as a separate choice.</small></label>
<label><input type="checkbox" name="create_calendar">Offer calendar creation
<small>Requires appointment editing or task access. The empty calendar may briefly be visible and SOGo may send an advisory.</small></label>
<p>To offer tasks on this new server, also enable calendar creation. Editing requires reading. Deleting requires editing.</p>
<label><input type="checkbox" name="task_read">Read tasks and categories</label>
<label><input type="checkbox" name="task_write">Save and edit tasks</label>
<label><input type="checkbox" name="task_delete">Permanently delete tasks</label>
</fieldset>
<fieldset><legend>6. Save the settings for your assistant</legend>
<p>Save these in a password manager. You will need them when adding
Ponsonby to your assistant after setup.</p>
<dl><dt>MCP server URL</dt><dd><code>https://{mcp}/mcp</code></dd>
<dt>Client ID</dt><dd><code>{client.identifier}</code></dd>
<dt>Client secret</dt><dd><code>{client.secret}</code></dd></dl>
<label>Assistant’s OAuth callback<input type="url" name="redirect" required value="{CALLBACK}" spellcheck="false">
<small>Use the default for ChatGPT or enter your client’s exact HTTPS callback.</small></label>
<label><input type="checkbox" name="saved" required>I saved the client ID and secret.</label>
</fieldset>
<p>Ponsonby will check Mailcow’s HTTPS and IMAPS certificates before
saving this registration. Startup may take a few minutes.</p>
<button value="allow">Verify and start Ponsonby</button></form>""")


def success(host):
    count = "five" if host.event_network else "four"
    notifications = ""
    if host.event_network:
        notifications = ("<p>To receive notifications, approve them on <strong>Allow access</strong>. "
                         "Then ask your assistant to subscribe for each mailbox.</p>")
    return page("Ponsonby is installed", f"""
<p>All {count} services are healthy. Return to the installer terminal.
<strong>Wait until both public addresses are verified before connecting.</strong></p>
<p>After verification, use OAuth with the client ID and secret you saved.</p>
<dl><dt>MCP server URL</dt><dd><code>https://{escape(host.mcp)}/mcp</code></dd></dl>
<p>Sign in through Mailcow and review <strong>Allow access</strong>.
Use a dedicated Mailcow app password for IMAP. Include CalDAV if you need calendars or tasks.
This first sign-in tests the public routes and Mailcow OAuth registration.</p>
{notifications}
<p>Setup has closed. You can close this tab and the SSH tunnel.</p>""")
