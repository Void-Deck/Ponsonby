// SPDX-License-Identifier: AGPL-3.0-only

//! One pending request, with a website review available even in a capable card.

use hyper::Response;
use serde_json::{Value, json};

use super::{
    ApprovalError, ApprovalId, ApprovalLedger, CredentialPrompt, FreshDraft, ReviewLogin,
    SendReview, SmtpCredential, SmtpEndpoint,
};
use crate::{
    discovery::client_capabilities::widget_origin,
    mailcow_https::Origin,
    outbox::approval::{
        chat::{self, CardAccess, ChatReview},
        passkey::dns_host,
    },
};

const URI: &str = "ui://ponsonby/send-review-v2.html";

/// Only construct this from the installation's trusted settings. The operator
/// must approve the precise card origin again if the MCP resource changes.
#[derive(Clone, PartialEq, Eq)]
pub struct ReviewSite {
    issuer: String,
    widget: String,
    inline: bool,
}

impl ReviewSite {
    pub fn new(
        issuer: &str,
        resource: &str,
        approved_widget: Option<&str>,
    ) -> Result<Self, ApprovalError> {
        let server = resource.strip_suffix("/mcp").ok_or(ApprovalError::Denied)?;
        if issuer == server
            || [issuer, server]
                .into_iter()
                .any(|origin| Origin::parse(origin).is_none() || dns_host(origin).is_none())
        {
            return Err(ApprovalError::Denied);
        }
        let widget = widget_origin(resource);
        Ok(Self {
            issuer: issuer.to_owned(),
            inline: approved_widget == Some(widget.as_str()),
            widget,
        })
    }

    pub fn resource(&self, uri: &str) -> Option<Value> {
        (uri == URI).then(|| {
            chat::review_resource(
                URI,
                json!({
                    "issuer":self.issuer, "widget":self.widget, "inline":self.inline
                }),
            )
        })
    }

    fn uses_website_passkey(&self, access: CardAccess<'_>) -> bool {
        access.passkey.origin == self.issuer && access.passkey.top_origin.is_none()
    }

    pub fn tools(&self, access: CardAccess<'_>) -> Vec<Value> {
        if !self.uses_website_passkey(access) {
            return Vec::new();
        }
        chat::tools_for(access, URI)
    }

    /// Access includes the current holder's website enrollment, independently
    /// authenticated by the caller. A message can never nominate its own key.
    pub fn request<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(PendingReview, Value), ApprovalError> {
        self.request_with_expiry(ledger, access, arguments, None, fresh)
    }

    #[cfg(feature = "approval-rehearsal")]
    pub(in crate::http) fn request_until<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        expires: i64,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(PendingReview, Value), ApprovalError> {
        self.request_with_expiry(ledger, access, arguments, Some(expires), fresh)
    }

    fn request_with_expiry<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        access: CardAccess<'_>,
        arguments: &[u8],
        expiry_limit: Option<i64>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(PendingReview, Value), ApprovalError> {
        if !self.uses_website_passkey(access) {
            return Err(ApprovalError::Denied);
        }
        let (mut review, result) =
            ChatReview::request_with_expiry(ledger, access, arguments, expiry_limit, fresh)?;
        review.require_chatgpt_card(&self.widget);
        Ok((
            PendingReview {
                site: self.clone(),
                review,
            },
            result,
        ))
    }
}

/// Server-only and short-lived. Never persist the draft or return the inner
/// card to an adapter that could bypass the installation's inline policy.
pub struct PendingReview {
    site: ReviewSite,
    review: ChatReview,
}

impl PendingReview {
    #[cfg(feature = "approval-rehearsal")]
    pub(in crate::http) fn locator(&self) -> &str {
        self.review.locator()
    }

    pub fn id(&self) -> &ApprovalId {
        self.review.id()
    }

    /// Resolve the fragment only after authenticating the holder through
    /// Mailcow. Neither opening the link nor loading the preview claims mail.
    pub fn open_browser<'a>(
        &self,
        ledger: &ApprovalLedger,
        locator: &str,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(SendReview, Response<String>), ApprovalError> {
        self.open_review(ledger, locator, login, fresh, CredentialPrompt::Paired)
    }

    /// For the isolated rehearsal, the locator selects the preview. The
    /// verified pairing stays on the server and still controls the decision.
    #[cfg(feature = "approval-rehearsal")]
    pub(in crate::http) fn open_private_preview<'a>(
        &self,
        ledger: &ApprovalLedger,
        locator: &str,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
    ) -> Result<(SendReview, Response<String>), ApprovalError> {
        self.open_review(
            ledger,
            locator,
            login,
            fresh,
            CredentialPrompt::Discoverable,
        )
    }

    fn open_review<'a>(
        &self,
        ledger: &ApprovalLedger,
        locator: &str,
        login: ReviewLogin<'_>,
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        prompt: CredentialPrompt,
    ) -> Result<(SendReview, Response<String>), ApprovalError> {
        let id = self.review.resolve_browser_request(
            locator,
            login.holder_id,
            login.paired_key,
            login.passkey,
        )?;
        SendReview::open_with_prompt(ledger, id, login, fresh, prompt)
    }

    /// Check current installation policy as well as the original opt-in.
    /// A rejected inline attempt never turns into a browser decision.
    pub async fn decide<'a>(
        &self,
        ledger: &mut ApprovalLedger,
        site: &ReviewSite,
        access: CardAccess<'_>,
        arguments: &[u8],
        fresh: impl FnOnce() -> Option<FreshDraft<'a>>,
        transport: Option<(&SmtpEndpoint, &SmtpCredential<'_>)>,
    ) -> Result<Value, ApprovalError> {
        if !site.inline || &self.site != site {
            return Err(ApprovalError::Denied);
        }
        self.review
            .decide(ledger, access, arguments, fresh, transport)
            .await
    }
}
