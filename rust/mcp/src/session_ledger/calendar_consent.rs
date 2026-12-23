// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic holder decisions for the selected calendar.
//! Only the surrounding adapter can authenticate external evidence or commit
//! effects. This state owns no provider, database or token issuer.

mod account;

pub(crate) use account::{AccountCalendarGrant, AccountSelection};

use std::{collections::BTreeMap, fmt};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    CalendarChoice,
    mail_consent::{valid_calendar_collection, valid_calendar_enrollment},
    opaque_id,
};

const REVIEW_SECONDS: i64 = 5 * 60;
const CODE_SECONDS: i64 = 60;
const SESSION_SECONDS: i64 = 30 * 24 * 60 * 60;
const RECORD_LIMIT: usize = 256;
const OPTION_LIMIT: usize = 128;

#[derive(Clone, PartialEq, Eq)]
pub struct HolderBinding {
    pub holder: String,
    pub connection: String,
    pub mailbox: String,
    pub policy_revision: String,
    pub client_id: String,
    pub resource: String,
    pub redirect_uri: String,
}

impl HolderBinding {
    fn valid(&self) -> bool {
        [
            &self.holder,
            &self.connection,
            &self.mailbox,
            &self.client_id,
            &self.resource,
            &self.redirect_uri,
        ]
        .into_iter()
        .all(|part| bounded_text(part, 2048))
            && bounded_text(&self.policy_revision, 128)
    }

    fn same_registration(&self, other: &Self) -> bool {
        self.holder == other.holder
            && self.connection == other.connection
            && self.mailbox == other.mailbox
            && self.client_id == other.client_id
            && self.resource == other.resource
            && self.redirect_uri == other.redirect_uri
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CalendarTarget {
    pub enrollment: String,
    pub collection: String,
    pub combined: bool,
}

impl CalendarTarget {
    fn valid(&self) -> bool {
        valid_calendar_enrollment(&self.enrollment) && valid_calendar_collection(&self.collection)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarPermissions {
    pub availability: bool,
    pub details: bool,
    pub location: bool,
    pub write: bool,
    pub delete: bool,
    pub task_read: bool,
    pub task_write: bool,
    pub task_delete: bool,
    pub task_categories: bool,
}

impl CalendarPermissions {
    pub(crate) fn valid(self, combined: bool) -> bool {
        let needs_details = self.location || self.write;
        let needs_task_read = self.task_write || self.task_categories;
        let has_event_dependencies =
            (self.details || !needs_details) && (self.write || !self.delete);
        let has_task_dependencies =
            (self.task_read || !needs_task_read) && (self.task_write || !self.task_delete);
        has_event_dependencies && has_task_dependencies && (combined || !self.task_read)
    }

    pub(super) fn retained(self, requested: Self) -> Self {
        Self {
            availability: self.availability && requested.availability,
            details: self.details && requested.details,
            location: self.location && requested.location,
            write: self.write && requested.write,
            delete: self.delete && requested.delete,
            task_read: self.task_read && requested.task_read,
            task_write: self.task_write && requested.task_write,
            task_delete: self.task_delete && requested.task_delete,
            task_categories: self.task_categories && requested.task_categories,
        }
    }

    pub(crate) fn permits(self, requested: Self) -> bool {
        self.retained(requested) == requested
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CalendarOption {
    pub id: String,
    pub name: String,
    pub target: CalendarTarget,
    pub ceiling: CalendarPermissions,
}

impl CalendarOption {
    fn valid(&self) -> bool {
        valid_opaque(&self.id, 32)
            && bounded_text(&self.name, 128)
            && self.target.valid()
            && self.ceiling.valid(self.target.combined)
    }
}

/// Scope of the older stock-list grants affected by a combined-calendar choice.
#[derive(Clone, PartialEq, Eq)]
pub struct SeparateListOffer {
    pub enrollment: String,
    pub write: bool,
    pub delete: bool,
}

impl SeparateListOffer {
    fn valid(&self) -> bool {
        valid_calendar_enrollment(&self.enrollment) && (self.write || !self.delete)
    }

    fn still_offered(&self, current: &Self) -> bool {
        current.valid()
            && self.enrollment == current.enrollment
            && self.write == current.write
            && (current.delete || !self.delete)
    }
}

pub struct Review {
    pub id: String,
    pub expires_at: i64,
    pub challenge: String,
    pub options: Vec<CalendarOption>,
    pub reviewed_choice: Option<String>,
    pub separate_lists: Option<SeparateListOffer>,
}

impl Review {
    fn valid(&self, now: i64) -> bool {
        if !valid_opaque(&self.id, 43)
            || !valid_opaque(&self.challenge, 43)
            || !valid_lifetime(now, self.expires_at, REVIEW_SECONDS)
            || self.options.len() > OPTION_LIMIT
        {
            return false;
        }
        let has_unambiguous_options = self.options.iter().enumerate().all(|(index, option)| {
            option.valid()
                && !self.options[..index]
                    .iter()
                    .any(|earlier| option.id == earlier.id || option.target == earlier.target)
        });
        let has_reviewed_choice = self.reviewed_choice.as_deref().is_none_or(|choice| {
            choice == "off" || self.options.iter().any(|option| option.id == choice)
        });
        let has_stock_offer = self.separate_lists.as_ref().is_none_or(|offer| {
            offer.valid()
                && self
                    .options
                    .iter()
                    .any(|option| option.ceiling.task_categories)
        });
        has_unambiguous_options && has_reviewed_choice && has_stock_offer
    }

    fn select(
        &self,
        selection: CalendarSelection<'_>,
        verifier: &impl ConsentVerifier,
    ) -> Result<Option<SelectedCalendar>, ConsentError> {
        let CalendarSelection::Selected {
            option_id,
            mut permissions,
        } = selection
        else {
            return Ok(None);
        };
        if !valid_opaque(option_id, 32) {
            return Err(ConsentError::Invalid);
        }
        let offered = self
            .options
            .iter()
            .find(|option| option.id == option_id)
            .ok_or(ConsentError::Stale)?;
        if self
            .reviewed_choice
            .as_deref()
            .is_some_and(|choice| choice != "off" && choice != option_id)
        {
            return Err(ConsentError::Stale);
        }
        if !permissions.valid(offered.target.combined) {
            return Err(ConsentError::Invalid);
        }
        if permissions.task_read {
            let stock = self.separate_lists.as_ref().ok_or(ConsentError::Stale)?;
            if (permissions.task_write && !stock.write)
                || (permissions.task_delete && !stock.delete)
            {
                return Err(ConsentError::Stale);
            }
            // Ponsonby includes categories with the managed-task read choice.
            permissions.task_categories = true;
        }
        let fresh = verifier
            .calendar(&offered.target)
            .ok_or(ConsentError::Stale)?;
        let selected = SelectedCalendar {
            target: offered.target.clone(),
            permissions,
        };
        if !offered.ceiling.permits(permissions)
            || fresh.name != offered.name
            || !selected.is_current(&fresh)
        {
            return Err(ConsentError::Stale);
        }
        Ok((permissions != CalendarPermissions::default()).then_some(selected))
    }
}

pub enum CalendarSelection<'a> {
    Off,
    Selected {
        option_id: &'a str,
        permissions: CalendarPermissions,
    },
}

pub enum MailChoice {
    Preserve,
    KeepOff,
    AllowMail,
}

pub struct Approval<'a> {
    pub review_id: &'a str,
    pub browser_proof: &'a str,
    pub calendar: CalendarSelection<'a>,
    pub mail: MailChoice,
    pub code: &'a str,
    pub code_expires_at: i64,
}

pub struct Exchange<'a> {
    pub code: &'a str,
    pub code_verifier: &'a str,
    pub client_proof: &'a str,
    pub session_id: &'a str,
    pub session_expires_at: i64,
}

/// Trusted evidence for the current holder relationship, OAuth registration
/// and exact provider eligibility. Authentication proofs never enter state.
pub trait ConsentVerifier {
    fn verify_holder(&self, review_id: &str, browser_proof: &str) -> Option<HolderBinding>;
    fn verify_client(&self, client_proof: &str) -> Option<HolderBinding>;
    fn calendar(&self, target: &CalendarTarget) -> Option<CalendarOption>;
    fn separate_lists(&self, offer: &SeparateListOffer) -> Option<SeparateListOffer>;
}

/// The surrounding transaction must withdraw only older list grants,
/// pending codes and unfinished approvals within this exact offer's scope.
pub struct Approved {
    pub withdraw_separate_lists: Option<SeparateListOffer>,
}

/// No browser credentials, code, provider content or internal identities.
#[derive(Debug, PartialEq, Eq)]
pub enum ConsentError {
    Invalid,
    Stale,
    Rejected,
    Replay,
}

#[derive(Clone)]
struct SelectedCalendar {
    target: CalendarTarget,
    permissions: CalendarPermissions,
}

impl SelectedCalendar {
    fn is_current(&self, fresh: &CalendarOption) -> bool {
        fresh.valid() && self.target == fresh.target && fresh.ceiling.permits(self.permissions)
    }
}

struct ReviewRecord {
    expires_at: i64,
    linked_session: Option<String>,
    offer: Option<Review>,
}

struct CodeRecord {
    expires_at: i64,
    challenge: String,
    decision: CodeDecision,
}

enum CodeDecision {
    Pending(PendingConsent),
    Exchanged(String),
    Retired,
}

struct PendingConsent {
    linked_session: Option<String>,
    task_offer: Option<SeparateListOffer>,
    calendar: Option<SelectedCalendar>,
    calendar_only: bool,
}

struct Session {
    expires_at: i64,
    mail_blocked: bool,
}

/// One isolated holder/session state machine. Its outputs are decisions
/// within this state only. There is no live token or SQLite write capability.
pub struct CalendarConsent {
    binding: HolderBinding,
    last_now: i64,
    reviews: BTreeMap<String, ReviewRecord>,
    codes: BTreeMap<[u8; 32], CodeRecord>,
    sessions: BTreeMap<String, Session>,
    active_session: Option<String>,
    calendar: Option<SelectedCalendar>,
    calendar_only: bool,
}

impl CalendarConsent {
    pub fn new(binding: HolderBinding) -> Result<Self, ConsentError> {
        if !binding.valid() {
            return Err(ConsentError::Invalid);
        }
        Ok(Self {
            binding,
            last_now: 0,
            reviews: BTreeMap::new(),
            codes: BTreeMap::new(),
            sessions: BTreeMap::new(),
            active_session: None,
            calendar: None,
            calendar_only: true,
        })
    }

    pub(crate) fn from_exchanged(
        binding: HolderBinding,
        now: i64,
        id: &str,
        expires_at: i64,
        mail_blocked: bool,
        calendar: Option<CalendarChoice<'_>>,
    ) -> Option<Self> {
        if now <= 0 || now >= expires_at {
            return None;
        }
        let mut state = Self::new(binding).ok()?;
        state.last_now = now;
        state.calendar_only = mail_blocked;
        state.sessions.insert(
            id.to_owned(),
            Session {
                expires_at,
                mail_blocked,
            },
        );
        state.active_session = Some(id.to_owned());
        state.calendar = calendar.map(|choice| SelectedCalendar {
            target: CalendarTarget {
                enrollment: choice.enrollment.to_owned(),
                collection: choice.collection.to_owned(),
                combined: choice.combined,
            },
            permissions: CalendarPermissions {
                availability: choice.availability,
                details: choice.details,
                location: choice.location,
                write: choice.write,
                delete: choice.delete,
                task_read: choice.task_categories.is_some(),
                task_write: choice.task_write,
                task_delete: choice.task_delete,
                task_categories: choice.task_categories == Some(true),
            },
        });
        Some(state)
    }

    /// Register the reviewed server-side offer without changing any grants.
    pub fn review(&mut self, now: i64, review: Review) -> Result<(), ConsentError> {
        if !review.valid(now) {
            return Err(ConsentError::Invalid);
        }
        self.advance(now)?;
        if self.reviews.contains_key(&review.id) {
            return Err(ConsentError::Stale);
        }
        if self.reviews.len() >= RECORD_LIMIT {
            return Err(ConsentError::Invalid);
        }
        self.reviews.insert(
            review.id.clone(),
            ReviewRecord {
                expires_at: review.expires_at,
                linked_session: self.active_session.clone(),
                offer: Some(review),
            },
        );
        Ok(())
    }

    /// Consume one authenticated review and apply only its immediate withdrawals.
    pub fn allow(
        &mut self,
        now: i64,
        approval: Approval<'_>,
        verifier: &impl ConsentVerifier,
    ) -> Result<Approved, ConsentError> {
        self.advance(now)?;
        let valid_proof = !approval.browser_proof.is_empty()
            && approval.browser_proof.len() <= crate::MAX_BODY_BYTES;
        if !valid_opaque(approval.review_id, 43) || !valid_proof {
            return Err(ConsentError::Invalid);
        }
        let holder = verifier
            .verify_holder(approval.review_id, approval.browser_proof)
            .ok_or(ConsentError::Rejected)?;
        if !self.binding.same_registration(&holder) {
            return Err(ConsentError::Rejected);
        }
        let record = self
            .reviews
            .get_mut(approval.review_id)
            .ok_or(ConsentError::Stale)?;
        let review = record.offer.take().ok_or(ConsentError::Stale)?;
        if self.binding != holder || record.linked_session != self.active_session {
            return Err(ConsentError::Stale);
        }
        if !valid_opaque(approval.code, 43)
            || !valid_lifetime(now, approval.code_expires_at, CODE_SECONDS)
        {
            return Err(ConsentError::Invalid);
        }
        let key = code_hash(approval.code);
        if self.codes.len() >= RECORD_LIMIT || self.codes.contains_key(&key) {
            return Err(ConsentError::Invalid);
        }

        let calendar = review.select(approval.calendar, verifier)?;
        if let Some(offer) = &review.separate_lists {
            let current = verifier.separate_lists(offer).ok_or(ConsentError::Stale)?;
            if !offer.still_offered(&current) {
                return Err(ConsentError::Stale);
            }
        }

        let calendar_only = match approval.mail {
            MailChoice::Preserve => self.calendar_only,
            MailChoice::KeepOff => true,
            MailChoice::AllowMail => false,
        };
        let linked_session = self.active_session.clone();
        self.retain_calendar(calendar.as_ref());
        if calendar_only {
            self.calendar_only = true;
            for session in self.sessions.values_mut() {
                session.mail_blocked = true;
            }
        }

        self.retire_pending();
        self.retire_reviews();
        self.codes.insert(
            key,
            CodeRecord {
                expires_at: approval.code_expires_at,
                challenge: review.challenge,
                decision: CodeDecision::Pending(PendingConsent {
                    linked_session,
                    task_offer: review.separate_lists.clone(),
                    calendar,
                    calendar_only,
                }),
            },
        );
        Ok(Approved {
            withdraw_separate_lists: review.separate_lists,
        })
    }

    /// Verify a one-time exact code and S256 proof before activating additions.
    pub fn exchange(
        &mut self,
        now: i64,
        exchange: Exchange<'_>,
        verifier: &impl ConsentVerifier,
    ) -> Result<(), ConsentError> {
        self.advance(now)?;
        if !valid_exchange_credentials(&exchange) {
            return Err(ConsentError::Rejected);
        }
        let key = code_hash(exchange.code);
        let code = self.codes.get(&key).ok_or(ConsentError::Rejected)?;
        let challenge =
            BASE64_URL_SAFE_NO_PAD.encode(digest(&SHA256, exchange.code_verifier.as_bytes()));
        if !bool::from(challenge.as_bytes().ct_eq(code.challenge.as_bytes())) {
            return Err(ConsentError::Rejected);
        }
        let binding = verifier
            .verify_client(exchange.client_proof)
            .ok_or(ConsentError::Rejected)?;
        if !self.binding.same_registration(&binding) {
            return Err(ConsentError::Rejected);
        }
        let linked_session_live = match &code.decision {
            CodeDecision::Pending(pending) => pending
                .linked_session
                .as_deref()
                .is_none_or(|id| self.session_is_live(now, id)),
            CodeDecision::Exchanged(_) | CodeDecision::Retired => true,
        };
        let previously_issued = self.codes.values().any(|record|
            matches!(&record.decision, CodeDecision::Exchanged(id) if id == exchange.session_id));
        let code = self.codes.get_mut(&key).ok_or(ConsentError::Rejected)?;
        if self.binding != binding || !linked_session_live {
            // Refusing an old code cannot cancel a newer holder review.
            if matches!(code.decision, CodeDecision::Pending(_)) {
                code.decision = CodeDecision::Retired;
            }
            return Err(ConsentError::Rejected);
        }
        let pending = match &code.decision {
            CodeDecision::Pending(pending) => pending,
            CodeDecision::Exchanged(id) => {
                let issued_session = id.clone();
                self.revoke(&issued_session);
                return Err(ConsentError::Replay);
            }
            CodeDecision::Retired => return Err(ConsentError::Rejected),
        };
        let valid_session = valid_opaque(exchange.session_id, 43)
            && valid_lifetime(now, exchange.session_expires_at, SESSION_SECONDS);
        if !valid_session
            || previously_issued
            || self.sessions.len() >= RECORD_LIMIT
            || self.sessions.contains_key(exchange.session_id)
        {
            return Err(ConsentError::Invalid);
        }
        if let Some(calendar) = &pending.calendar {
            let eligible = verifier
                .calendar(&calendar.target)
                .is_some_and(|fresh| calendar.is_current(&fresh));
            let tasks_current = !calendar.permissions.task_read
                || pending.task_offer.as_ref().is_some_and(|offer| {
                    verifier
                        .separate_lists(offer)
                        .is_some_and(|current| offer.still_offered(&current))
                });
            if !eligible || !tasks_current {
                code.decision = CodeDecision::Retired;
                return Err(ConsentError::Rejected);
            }
        }
        self.calendar = pending.calendar.clone();
        self.calendar_only = pending.calendar_only;
        let session_id = exchange.session_id.to_owned();
        self.sessions.insert(
            session_id.clone(),
            Session {
                expires_at: exchange.session_expires_at,
                mail_blocked: self.calendar_only,
            },
        );
        self.active_session = Some(session_id.clone());
        code.decision = CodeDecision::Exchanged(session_id);
        self.retire_reviews();
        Ok(())
    }

    /// The simulated rights still attached to this exact live session.
    pub fn calendar_for(
        &self,
        now: i64,
        session_id: &str,
    ) -> Option<(&CalendarTarget, CalendarPermissions)> {
        if self.active_session.as_deref() != Some(session_id)
            || !self.session_is_live(now, session_id)
        {
            return None;
        }
        let calendar = self.calendar.as_ref()?;
        Some((&calendar.target, calendar.permissions))
    }

    /// Consent-level mail restriction. Mail tool grants remain independent.
    pub fn mail_blocked(&self, session_id: &str) -> bool {
        self.calendar_only
            || self
                .sessions
                .get(session_id)
                .is_none_or(|session| session.mail_blocked)
    }

    /// Retire a local session and any pending decision that relies on it.
    pub fn revoke(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
        if self.active_session.as_deref() == Some(session_id) {
            self.active_session = None;
            self.calendar = None;
            self.retire_pending();
            self.retire_reviews();
        }
    }

    fn session_is_live(&self, now: i64, session: &str) -> bool {
        now >= self.last_now
            && self
                .sessions
                .get(session)
                .is_some_and(|known| now < known.expires_at)
    }

    fn advance(&mut self, now: i64) -> Result<(), ConsentError> {
        if now <= 0 || now < self.last_now {
            return Err(ConsentError::Invalid);
        }
        self.last_now = now;
        self.reviews.retain(|_, record| now < record.expires_at);
        self.codes.retain(|_, record| now < record.expires_at);
        self.sessions.retain(|_, session| now < session.expires_at);
        if self
            .active_session
            .as_ref()
            .is_some_and(|id| !self.sessions.contains_key(id))
        {
            self.active_session = None;
            self.calendar = None;
        }
        Ok(())
    }

    fn retain_calendar(&mut self, requested: Option<&SelectedCalendar>) {
        let Some((current, requested)) = self.calendar.as_mut().zip(requested) else {
            self.calendar = None;
            return;
        };
        if current.target == requested.target {
            current.permissions = current.permissions.retained(requested.permissions);
            if current.permissions != CalendarPermissions::default() {
                return;
            }
        }
        self.calendar = None;
    }

    fn retire_pending(&mut self) {
        for code in self.codes.values_mut() {
            if matches!(code.decision, CodeDecision::Pending(_)) {
                code.decision = CodeDecision::Retired;
            }
        }
    }

    fn retire_reviews(&mut self) {
        for review in self.reviews.values_mut() {
            review.offer = None;
        }
    }
}

impl fmt::Display for ConsentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Invalid => "Invalid consent input.",
            Self::Stale => "Consent review is unavailable.",
            Self::Rejected | Self::Replay => "Authorization code was rejected.",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ConsentError {}

impl fmt::Debug for Approved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approved")
            .field(
                "has_list_retirement",
                &self.withdraw_separate_lists.is_some(),
            )
            .finish()
    }
}

fn bounded_text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty()
        && value.encode_utf16().take(limit + 1).count() <= limit
        && !value.chars().any(char::is_control)
}

fn valid_opaque(value: &str, length: usize) -> bool {
    value.len() == length && opaque_id(value)
}

fn valid_lifetime(now: i64, expires: i64, limit: i64) -> bool {
    now > 0 && now < expires && expires.saturating_sub(now) <= limit
}

fn valid_exchange_credentials(exchange: &Exchange<'_>) -> bool {
    let verifier = exchange.code_verifier;
    valid_opaque(exchange.code, 43)
        && (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        && !exchange.client_proof.is_empty()
        && exchange.client_proof.len() <= crate::MAX_BODY_BYTES
}

fn code_hash(code: &str) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest(&SHA256, code.as_bytes()).as_ref());
    hash
}
