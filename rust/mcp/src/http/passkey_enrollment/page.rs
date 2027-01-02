// SPDX-License-Identifier: AGPL-3.0-only

//! A top-level HTTP component for the authenticated mailbox owner.

use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD as URL64, Engine as _};
use hyper::{Method, Request, Response, header};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::{
    ApprovalError, Authority, Confirmation, EnrollmentAction, EnrollmentLogin, EnrollmentStart,
    PairingVersion, PasskeyStore, Registration, object, random,
};

pub const PASSKEY_PATH: &str = "/passkeys";
pub const PASSKEY_BODY_LIMIT: usize = crate::MAX_BODY_BYTES;
pub const PASSKEY_VIEW_HEADER: &str = "x-ponsonby-passkey-view";

const STYLE: &str = include_str!("../dispatch/browser/page.css");
const SCRIPT: &str = include_str!("page.js");

pub struct EnrollmentPage {
    authority: Authority,
    view: String,
    stage: Box<Stage>,
}

pub enum EnrollmentPageStep {
    Awaiting(EnrollmentPage, Response<String>),
    Finished(Response<String>),
}

enum Stage {
    Choose(PairingVersion),
    Register(Registration),
    Confirm(Confirmation),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    action: Action,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Enroll,
    Replace,
    Remove,
}

impl EnrollmentPage {
    /// Call only after a successful Mailcow login. The display mailbox must
    /// come from that same verified account. Keep the returned page in private
    /// state bound to that session. Serve it only on the configured origin.
    pub fn open(
        store: &PasskeyStore,
        login: EnrollmentLogin<'_>,
        display_mailbox: &str,
    ) -> Result<(Self, Response<String>), ApprovalError> {
        if display_mailbox.is_empty()
            || display_mailbox.len() > 512
            || display_mailbox.chars().any(char::is_control)
            || !crate::outbox::approval::reviewable_text(display_mailbox)
        {
            return Err(ApprovalError::Denied);
        }
        login.rp_id()?;
        let (ceremony_epoch, generation, credential) = store.current(login)?;
        let page = Self {
            authority: Authority::new(login),
            view: URL64.encode(random()?),
            stage: Box::new(Stage::Choose(PairingVersion {
                ceremony_epoch,
                generation,
            })),
        };
        let response = document(&page.view, display_mailbox, credential.is_some())?;
        Ok((page, response))
    }

    /// An opaque lookup key and cross-site request forgery proof, not a login.
    pub fn view(&self) -> &str {
        &self.view
    }

    /// Bound the body to PASSKEY_BODY_LIMIT before buffering. Reauthenticate
    /// the original server-side session and remove its pending page atomically
    /// before calling this method. Retain a returned page only for that session.
    pub fn advance(
        mut self,
        store: &PasskeyStore,
        login: EnrollmentLogin<'_>,
        request: &Request<Vec<u8>>,
    ) -> Result<EnrollmentPageStep, ApprovalError> {
        self.authority.check(login)?;
        if !exact_request(request, login.origin, &self.view) {
            return Err(ApprovalError::Denied);
        }
        if request.method() == Method::DELETE {
            return Ok(EnrollmentPageStep::Finished(json_reply(
                json!({"done": true}),
            )?));
        }
        let (stage, options) = match *self.stage {
            Stage::Choose(pairing) => {
                let choice: Choice = object(request.body(), 256)?;
                let action = match choice.action {
                    Action::Enroll => EnrollmentAction::Enroll,
                    Action::Replace => EnrollmentAction::Replace,
                    Action::Remove => EnrollmentAction::Remove,
                };
                match store.begin_change(login, action, Some(&pairing))? {
                    EnrollmentStart::Create(registration, options) => {
                        (Stage::Register(registration), json!({"create": options}))
                    }
                    EnrollmentStart::Prove(confirmation, options) => {
                        (Stage::Confirm(confirmation), json!({"prove": options}))
                    }
                }
            }
            Stage::Register(registration) => {
                let (epoch, generation, _) = store.current(login)?;
                if epoch != registration.binding.ceremony_epoch
                    || generation != registration.binding.expected_pairing_generation
                {
                    return Err(ApprovalError::Changed);
                }
                let (confirmation, options) = registration.register(login, request.body())?;
                (Stage::Confirm(confirmation), json!({"prove": options}))
            }
            Stage::Confirm(confirmation) => {
                // Prepare the success response before changing private state.
                let reply = json_reply(json!({"done": true}))?;
                store.confirm(confirmation, login, request.body())?;
                return Ok(EnrollmentPageStep::Finished(reply));
            }
        };
        self.view = URL64.encode(random()?);
        *self.stage = stage;
        let response = json_reply(json!({"view": self.view, "options": options}))?;
        Ok(EnrollmentPageStep::Awaiting(self, response))
    }
}

fn exact_request(request: &Request<Vec<u8>>, origin: &str, proof: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    let headers = request.headers();
    let exact = |name: header::HeaderName, value: &str| {
        headers
            .get_all(name)
            .iter()
            .map(|header| header.as_bytes())
            .eq([value.as_bytes()])
    };
    let site = header::HeaderName::from_static("sec-fetch-site");
    let supplied = headers.get_all(PASSKEY_VIEW_HEADER).iter();
    let mut supplied = supplied.map(|header| header.as_bytes());
    let has_proof = supplied
        .next()
        .is_some_and(|provided| bool::from(proof.as_bytes().ct_eq(provided)))
        && supplied.next().is_none();
    let size = request.body().len();
    let has_method = match *request.method() {
        Method::POST => size > 0,
        Method::DELETE => size == 0,
        _ => false,
    };
    let target = request.uri();
    let has_exact_path = target.scheme().is_none()
        && target.authority().is_none()
        && target.path() == PASSKEY_PATH
        && target.query().is_none();
    has_method
        && has_exact_path
        && size <= PASSKEY_BODY_LIMIT
        && exact(header::HOST, host)
        && exact(header::ORIGIN, origin)
        && exact(header::CONTENT_TYPE, "application/json")
        && !headers.contains_key(header::CONTENT_ENCODING)
        && !headers.contains_key(header::TRANSFER_ENCODING)
        && (!headers.contains_key(header::CONTENT_LENGTH)
            || exact(header::CONTENT_LENGTH, &size.to_string()))
        && (!headers.contains_key(&site) || exact(site, "same-origin"))
        && has_proof
}

fn document(view: &str, mailbox: &str, paired: bool) -> Result<Response<String>, ApprovalError> {
    let style = BASE64_STANDARD.encode(digest(&SHA256, STYLE.as_bytes()));
    let script = BASE64_STANDARD.encode(digest(&SHA256, SCRIPT.as_bytes()));
    let csp = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none';          form-action 'none'; connect-src 'self'; style-src 'sha256-{style}';          script-src 'sha256-{script}'"
    );
    let mailbox = mailbox
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let choices = if paired {
        r#"<p>A passkey is paired with this mailbox. Keep it available to replace or remove it here.</p>
<button type="button" data-action="replace" disabled>Replace passkey</button>
<button type="button" data-action="remove" disabled>Remove passkey</button>"#
    } else {
        r#"<button type="button" data-action="enroll" disabled>Set up passkey</button>"#
    };
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mailbox passkey · Ponsonby</title><style>{STYLE}</style></head>
<body><main data-view="{view}" data-path="{PASSKEY_PATH}"><header>Ponsonby</header>
<h1>Mailbox passkey</h1><p>Signed in as <bdi>{mailbox}</bdi>.</p>
<p>Use your passkey to approve or decline each message. Pairing a passkey won’t send mail or give an assistant permission to send.</p>
<div id="choices">{choices}</div>
<p id="status" role="status" tabindex="-1">Open this page in a browser with JavaScript and passkeys enabled.</p>
<div id="options" hidden>
<button type="button" id="continue">Continue</button>
<button type="button" id="cancel">Cancel</button>
</div>
<p><a href="/authorize?view=connections">Return to Your connections</a></p>
</main><script>{SCRIPT}</script></body></html>"#
    );
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            "permissions-policy",
            "publickey-credentials-create=(self), publickey-credentials-get=(self)",
        )
        .body(html)
        .map_err(|_| ApprovalError::Unavailable)
}

fn json_reply(body: Value) -> Result<Response<String>, ApprovalError> {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body.to_string())
        .map_err(|_| ApprovalError::Unavailable)
}
