# Mailbox passkey enrollment component

A mailbox holder can pair one passkey with the configured HTTPS site for
draft reviews. The controls can run in the standalone qualification
listener and in the [installed rehearsal](../../tests/installed_upgrade/README.md#rehearse-approval-of-one-fictional-draft).
They are off by default. The [approved sending setup](approved-sending.md)
opens a shared approval ledger and pairing store with an independent
checkpoint. Only the browser can enroll a credential. A private preview link cannot
enroll or replace a key.

## Mailbox holder flow

Open **Your connections** and sign in through Mailcow. **Manage mailbox
passkey** is available even when the mailbox has no assistant sessions.
Confirm the mailbox shown on the page. Choose **Set up passkey**, create
a passkey, then verify it with your browser. The site records it only
after verification. The credential uses a randomly
assigned account handle. The handle and the passkey’s display name omit
the mailbox address. Pairing gives an assistant no authority to send.
Each [send request](permissions.md#review-a-send-request) needs its own
passkey approval for the exact draft.

If verification cannot start, no pairing has changed. Return to **Your
connections** and sign in again. For support, share only the failed step
and the HTTP status if shown. If a later step cannot confirm the change,
check which passkey is paired before trying again.

Replacing a passkey requires both the current passkey and the new one.
Removing a pairing requires the current passkey. Keep access to the
current passkey until the change finishes. If you cancel after creating a
passkey, you can remove that unused credential from your password manager.
Removing a pairing from Ponsonby leaves the credential in your password
manager. A lost passkey recovery process is outside the component.

## Deployment boundary

Standalone qualification uses the trusted JSON input to `http::Listeners::open` or
`open_private`. Supply an optional `passkeyStore` object with an absolute
`directory` and a separate 32-byte `key` array. Keep the key private.
The listener requires an activated mailbox-owners ledger, configured
Mailcow browser registration, and an existing protected store. Omitting
`passkeyStore` leaves the route off. An invalid configured store prevents
listener startup. The installed service uses the explicit `--approved-sending` command
and protected mounts instead of the standalone JSON setting.

The issuer serves the exact `/passkeys` path on the configured top-level
HTTPS origin. The verified Mailcow callback provides the mailbox and
sets a secure, same-site browser cookie for these controls. A server-only
secret binds each view to that sign-in. A new view invalidates the earlier
one in the same browser session. Each successful stage replaces its
single-use proof. Requests cannot supply the mailbox or reuse a test
ceremony’s challenge or assertion.

The page posts only to its own issuer and path. It uses Fetch’s CORS mode
because WebKit can otherwise send a null Origin under the page’s
`no-referrer` policy. This keeps the issuer Origin without a Referer.
The page refuses redirects and its content security policy limits connections
to the issuer. The server rejects missing, null or different origins.

The controls expire by the original Mailcow sign-in deadline and at most
five minutes after verification. Signing out of Ponsonby and starting a
new connections sign-in discard that browser’s pending view. Restart
discards all sign-ins and pending pages. The listener permits up to four
active sign-ins per mailbox and 64 in total. It caps the body at 16 KiB
before buffering. These controls do not create an assistant session or
grant permission to send mail.

Standalone qualification needs a private 0700 storage directory and a separate
server-only 32-byte store key. The pairing record requires mode 0600.
Provision the store once with `PasskeyStore::initialize`. Reopen that same
store on restart. Keep the key and pairing record within the installation’s
private recovery boundary and out of exports and logs. Reinitializing after
an error would lose existing pairing state. If a save reports an error, sign
in again and read the current pairing before attempting another change.
Each successful change updates the generation. The installed service checks
the current pairing and generation, including after a replacement
or removal.
A rollback to an earlier pairing store requires a separate recovery
decision because it can restore an older key or generation.

The site requires user verification for creation and assertion. Creation
requests an ES256 key and WebAuthn’s `none` attestation mode. The server
refuses extensions and nonzero signature counters. The relying party is the
exact domain of the configured HTTPS origin. Embedded pages and IP origins
are ineligible. `none` attestation gives no evidence of authenticator make,
hardware storage or sync provider. After creation, Ponsonby checks a
signature over a fresh challenge before saving the key. Authenticators and
browsers that use a different profile may be unsupported. The installed
route, private backup and restore, and supported authenticators need
qualification before use.
See the [WebAuthn registration and assertion procedures][webauthn].

## Verify the component

From `rust/`, run `cargo test --frozen --release --test passkey_enrollment`.
The suite exercises the store, WebAuthn verification and HTTP component
with synthetic sign-ins and credentials. Qualification of the listener
also requires a Mailcow authorization callback, browser requests with the
issuer cookie, and independent checks of account isolation and expiry.

For the setup and cancellation journey, use Node 24, Chromium, OpenSSL
and jq. Run these commands from the repository root.

```sh
session_test=$(cd rust && cargo test --frozen --release --all-features \
  --test http_session --no-run --message-format=json | \
  jq -r 'select(.target.name=="http_session" and .executable!=null).executable')
node tests/holder_passkey_browser.mjs "$session_test"
```

This exercises the rendered issuer page and request headers with a fictional
sign-in. It cancels before creating a credential.

[webauthn]: https://www.w3.org/TR/webauthn-3/#sctn-rp-operations
