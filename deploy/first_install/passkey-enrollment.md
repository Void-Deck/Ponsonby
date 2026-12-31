# Mailbox passkey enrollment component

This development component prepares a passkey for browser review of a
Ponsonby draft. It gives the mailbox holder one pairing for the configured
HTTPS site. The installed service does not expose these controls yet.

## Mailbox holder flow

Sign in through Mailcow and confirm the mailbox shown on the page. Choose
**Set up passkey**, create a passkey, then verify it with your browser. The
site records it only after verification. The credential uses a randomly
assigned account handle. The handle and the passkey’s display name omit
the mailbox address.

Replacing a passkey requires both the current passkey and the new one.
Removing a pairing requires the current passkey. Keep access to the
current passkey until the change finishes. If you cancel after creating a
passkey, you can remove that unused credential from your password manager.
Removing a pairing from Ponsonby leaves the credential in your password
manager. A lost passkey recovery process is outside the component.

## Deployment boundary

`http::passkey_enrollment::EnrollmentPage` is a component for the configured
top-level HTTPS site. The adapter must obtain the holder and displayed
mailbox from verified Mailcow sign-in. Keep a server-only random secret
per sign-in. Complete each stage within five minutes of the verified sign-in
and discard pending pages on sign-out, expiry and restart. Limit how many
pages each holder and the server can retain. Bind the random view proof to
the session and consume it once. The component checks the exact configured
origin and host, the origin of the POST or DELETE, the request shape and
the view proof. Cap the body at 16 KiB before buffering. An assistant
connection has no access to this session or its pending pages.

The service account needs a private 0700 storage directory and a separate
server-only 32-byte store key. The pairing record requires mode 0600.
Provision the store once with `PasskeyStore::initialize`. Reopen that same
store on restart. Keep the key and pairing record within the installation’s
private recovery boundary and out of exports and logs. Reinitializing after
an error would lose existing pairing state. If a save reports an error, sign
in again and read the current pairing before attempting another change.
Each successful change updates the generation. Future send-review integration
must use the current pairing and generation, including after a replacement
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
with synthetic sign-ins and credentials.

[webauthn]: https://www.w3.org/TR/webauthn-3/#sctn-rp-operations
