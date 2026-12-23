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
    return page("Connect one mailbox", f"""
{notice}<p>The mailbox holder signs in through Mailcow and approves access
separately. The provider of a connected assistant can receive any content
its tools return.</p>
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
<fieldset><legend>2. Choose the mailbox</legend>
<label>Mailbox login<input name="mailbox" type="email" placeholder="assistant@example.org"
required autocapitalize="none" spellcheck="false"><small>This mailbox also signs in to approve access.</small></label>
<label>IMAP app password<input name="password" type="password" required autocomplete="off">
<small>Generate an app password with IMAP access for this mailbox.
Keep the regular login password in Mailcow.</small></label>
<p>Choose the maximum inbox access. Leave both off to connect without reading mail.</p>
<label><input type="checkbox" name="listing">List messages
<small>Includes message references, sender, subject, received time and read state.</small></label>
<label><input type="checkbox" name="body">Read message text
<small>Includes readable text extracted from HTML. No attachments.</small></label>
</fieldset>
<fieldset><legend>3. Save the settings for your assistant</legend>
<p>Save these in a password manager. You will need them when adding
Ponsonby to your assistant after setup.</p>
<dl><dt>MCP server URL</dt><dd><code>https://{mcp}/mcp</code></dd>
<dt>Client ID</dt><dd><code>{client.identifier}</code></dd>
<dt>Client secret</dt><dd><code>{client.secret}</code></dd></dl>
<label>Assistant’s OAuth callback<input type="url" name="redirect" required value="{CALLBACK}" spellcheck="false">
<small>Use the default for ChatGPT or enter your client’s exact HTTPS callback.</small></label>
<label><input type="checkbox" name="saved" required>I saved the client ID and secret.</label>
</fieldset>
<p>Ponsonby will check Mailcow’s TLS certificates and IMAP login before
saving credentials on this server. Startup may take a few minutes.</p>
<button value="allow">Verify and start Ponsonby</button></form>""")


def success(host):
    return page("Ready to connect", f"""
<p>The four services are healthy. Add this MCP server in your assistant
with OAuth and the client ID and secret you saved.</p>
<dl><dt>MCP server URL</dt><dd><code>https://{escape(host.mcp)}/mcp</code></dd></dl>
<p>Sign in as the mailbox holder and review <strong>Allow access</strong>.
This first sign-in tests the public routes and Mailcow OAuth registration.</p>
<p>Setup has closed. You can close this tab and the SSH tunnel.</p>""")
