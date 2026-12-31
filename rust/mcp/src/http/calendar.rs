// SPDX-License-Identifier: AGPL-3.0-only

use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::hmac;
use rustls::RootCertStore;
use serde::Deserialize;

pub(crate) mod account;
pub(crate) mod setup;

/// Display hints only. No provider values enter the user's sign-in page.
pub(super) type CalendarIssues = std::collections::BTreeSet<crate::caldav::CalendarIssue>;

use super::{Endpoint, Settings, trust_anchor};
use crate::{
    caldav::{CalDavAccount, DiscoveryPolicy},
    calendar_claim::{
        CalendarChecks, CalendarClaim, Creation,
        attempts::{CalendarAttemptIdentity, CalendarReferenceScope},
    },
    event_calendar::valid_zone,
    session_ledger::{
        calendar_consent::CalendarPermissions,
        connection::{CalendarTarget, CombinedCalendar},
        mail_consent::{CalendarEvidence, StockOffer},
        opaque_id,
    },
    stored_session::{CalendarAuthority, CalendarSource, TaskIdentity},
};

/// Immutable operator limits and routing for one confirmed creation.
/// The disposable launcher attests origin, native path, policy and consent
/// identifier together. The anchored claim cannot prove that binding.
/// Production must derive it from the saved policy on every use.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Enrollment {
    creation: Option<Creation>,
    #[serde(default, deserialize_with = "setup::provided")]
    pub(super) setup: Option<setup::Settings>,
    #[serde(default)]
    picker: bool,
    origin: String,
    port: u16,
    #[serde(rename = "caPem", deserialize_with = "trust_anchor")]
    roots: RootCertStore,
    password: String,
    #[serde(default)]
    enrollment: String,
    #[serde(default)]
    collection: String,
    zone: String,
    unrestricted_history: bool,
    #[serde(default)]
    availability: bool,
    details: bool,
    location: bool,
    #[serde(default)]
    task_read: bool,
    #[serde(default)]
    task_write: bool,
    #[serde(default)]
    task_delete: bool,
    #[serde(default)]
    write: bool,
}

struct CalendarIdentity {
    reference_key: [u8; 32],
    mailbox: String,
    owner_id: String,
    connection_id: String,
    mailbox_id: String,
    issuer: String,
    subject: String,
    client_id: String,
    resource: String,
    origin: String,
    principal: String,
}

pub(super) struct Confirmed {
    enrollment: Enrollment,
    claim: CalendarClaim,
    tasks: Option<TaskIdentity>,
    stock_enrollment: Option<String>,
}

impl Enrollment {
    pub(super) fn has_picker(&self) -> bool {
        self.picker
    }

    pub(super) fn confirm(self, config: &Settings) -> Option<Confirmed> {
        // Older reader-only profiles used the login as their subject.
        // In both formats the claim and DAV principal bind to the login.
        let uses_legacy_login_subject =
            config.browser.is_none() && config.subject == config.mailbox;
        if !(config.has_opaque_subject() || uses_legacy_login_subject)
            || self.enrollment.len() != 43
            || !opaque_id(&self.enrollment)
            || !(self.details || self.availability || self.task_read)
            || !self.unrestricted_history
            || !valid_zone(&self.zone)
        {
            return None;
        }
        let claim = CalendarClaim::open(
            self.creation.as_ref()?,
            CalendarChecks::default(),
            config.uid,
            &config.reference_key,
            &config.mailbox,
            &self.collection,
        )?;
        Some(self.bind(config, claim))
    }

    fn bind(self, config: &Settings, claim: CalendarClaim) -> Confirmed {
        let identity = CalendarIdentity::new(config, &self.origin);
        let stock_enrollment = identity
            .as_ref()
            .and_then(|owner| owner.stock_enrollment(&claim));
        let tasks = stock_enrollment
            .as_deref()
            .filter(|_| self.task_read)
            .and_then(|stock| {
                identity.as_ref()?.task_identity(
                    &self.collection,
                    &self.enrollment,
                    stock,
                    self.task_write,
                    self.task_delete,
                )
            });
        Confirmed {
            enrollment: self,
            claim,
            tasks,
            stock_enrollment,
        }
    }
}

impl CalendarIdentity {
    fn new(c: &Settings, origin: &str) -> Option<Self> {
        Some(Self {
            reference_key: c.reference_key,
            mailbox: c.mailbox.clone(),
            owner_id: c.owner_id.clone(),
            connection_id: c.connection_id.clone(),
            mailbox_id: c.mailbox_id.clone(),
            issuer: c.issuer.clone(),
            subject: c.subject.clone(),
            client_id: c.client_id.clone(),
            resource: c.resource.clone(),
            origin: origin.to_owned(),
            principal: crate::caldav::encoded_principal(origin, &c.mailbox)?,
        })
    }

    fn scope(&self) -> CalendarReferenceScope<'_> {
        CalendarReferenceScope {
            owner_id: &self.owner_id,
            connection_id: &self.connection_id,
            mailbox_id: &self.mailbox_id,
        }
    }

    fn attempt_identity(&self) -> CalendarAttemptIdentity<'_> {
        CalendarAttemptIdentity {
            scope: self.scope(),
            principal: &self.principal,
        }
    }

    fn stock_enrollment(&self, claim: &CalendarClaim) -> Option<String> {
        let home = format!("{}/Calendar/", self.principal);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.reference_key);
        mac(
            &key,
            &[
                "ponsonby/stock-task-lists/v1",
                &self.owner_id,
                &self.connection_id,
                &self.mailbox_id,
                &self.issuer,
                &self.subject,
                &self.client_id,
                &self.resource,
                &self.origin,
                &home,
                claim.store_id(),
            ],
        )
    }

    fn task_identity(
        &self,
        collection: &str,
        enrollment: &str,
        stock_enrollment: &str,
        write: bool,
        delete: bool,
    ) -> Option<TaskIdentity> {
        let home = format!("{}/Calendar/", self.principal);
        let collection_path = format!("{home}{collection}/");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.reference_key);
        let calendar_key =
            self.attempt_identity()
                .key(&self.reference_key, &self.origin, collection)?;
        let list_ref = mac(
            &calendar_key,
            &["ponsonby/calendar-task-list/v1", enrollment],
        )?;
        let note_scope = mac(
            &key,
            &[
                "ponsonby/stock-task-workspace/v1",
                stock_enrollment,
                &self.origin,
                &home,
                &self.principal,
                &self.principal,
                &self.mailbox,
                "notes",
                &list_ref,
                &collection_path,
            ],
        )?;
        let claim_scope = mac(&key, &["ponsonby/task-notes/v1", &note_scope, "collection"])?;
        Some(TaskIdentity {
            list_ref,
            note_scope,
            claim_scope,
            write,
            delete,
        })
    }
}

fn mac(key: &hmac::Key, fields: &[&str]) -> Option<String> {
    Some(B64.encode(hmac::sign(key, &serde_json::to_vec(fields).ok()?)))
}

impl Endpoint {
    /// Keep the failure signals alive through the final request and worker.
    /// Include stores that can issue their first claim after startup.
    pub(super) fn calendar_checks(&self) -> [Option<CalendarChecks>; 3] {
        [
            self.calendar
                .as_ref()
                .map(|calendar| calendar.claim.checks.clone()),
            self.calendar_setup
                .as_ref()
                .and_then(setup::Setup::calendar_checks),
            self.account_calendar_setup
                .as_ref()
                .and_then(account::AccountSetup::calendar_checks),
        ]
    }

    fn confirmed_calendar(&self) -> Option<&Confirmed> {
        self.calendar
            .as_ref()
            .or_else(|| self.calendar_setup.as_ref()?.confirmed())
    }

    pub(super) fn browser_calendar(&self) -> Option<CombinedCalendar<'_>> {
        let confirmed = self.confirmed_calendar()?;
        let source = self.calendar(None).filter(|_| self.calendar_picker)?;
        Some(CombinedCalendar {
            claim: &confirmed.claim,
            enrollment: source.enrollment,
            collection: source.collection,
            stock_enrollment: confirmed.stock_enrollment.as_deref(),
        })
    }

    pub(super) fn verify_browser_calendar(
        &self,
        password: Option<&str>,
        current: impl Fn() -> bool,
    ) -> Option<CalendarEvidence> {
        let binding = self.browser_calendar()?;
        let source = self.calendar(password)?;
        let current = || current() && binding.claim.with_current(|active| active);
        if !current() {
            return None;
        }
        let (name, can_write, can_delete) = tokio::runtime::Handle::current().block_on(
            source
                .account
                .verify_consent_target(source.policy, source.collection, &current),
        )?;
        if self.calendar_setup.is_some() {
            let observation = binding.claim.begin_read()?;
            tokio::runtime::Handle::current().block_on(source.account.verify_setup_target(
                source.collection,
                true,
                &current,
                &|| observation.retire(),
            ))?;
        }
        let task_read = source.tasks.is_some();
        let task_write = source.tasks.is_some_and(|tasks| tasks.write) && can_write;
        let write = source.write && can_write;
        let task_delete =
            task_write && can_delete && source.tasks.is_some_and(|tasks| tasks.delete);
        Some(CalendarEvidence {
            name,
            combined: true,
            requires_creation_claim: true,
            ceiling: CalendarPermissions {
                availability: source.availability,
                details: source.details,
                location: source.location,
                write,
                delete: write && can_delete,
                task_read,
                task_categories: task_read,
                task_write,
                task_delete,
            },
            stock: binding
                .stock_enrollment
                .filter(|_| task_read)
                .map(|enrollment| StockOffer::new(enrollment.to_owned(), task_write, task_delete)),
            enrollment: source.enrollment.to_owned(),
            collection: source.collection.to_owned(),
        })
    }

    pub(super) fn verify_browser_calendars(
        &self,
        password: Option<&str>,
        issues: &mut CalendarIssues,
        current: impl Fn() -> bool,
    ) -> Vec<CalendarEvidence> {
        if !self.calendar_picker || !current() {
            return Vec::new();
        }
        let mut selected = self
            .verify_browser_calendar(password, &current)
            .into_iter()
            .collect::<Vec<_>>();
        if let Some(setup) = &self.calendar_setup {
            selected.extend(setup.existing_choices(
                &self.config,
                password,
                None,
                Some(issues),
                current,
            ));
        }
        selected.truncate(128);
        selected
    }

    pub(super) fn verify_browser_selection(
        &self,
        password: Option<&str>,
        probe: impl Fn() -> Option<CalendarTarget>,
    ) -> Vec<CalendarEvidence> {
        let Some(target) = probe() else {
            return Vec::new();
        };
        let current = || probe().as_ref() == Some(&target);
        match &target {
            CalendarTarget::Combined => self
                .verify_browser_calendar(password, current)
                .into_iter()
                .collect(),
            CalendarTarget::Existing(collection) => {
                self.calendar_setup.as_ref().map_or_else(Vec::new, |setup| {
                    setup.existing_choices(&self.config, password, Some(collection), None, current)
                })
            }
        }
    }

    pub(super) fn calendar<'a>(&'a self, password: Option<&'a str>) -> Option<CalendarSource<'a>> {
        let confirmed = self.confirmed_calendar()?;
        let c = &confirmed.enrollment;
        let account = CalDavAccount {
            origin: &c.origin,
            port: c.port,
            roots: &c.roots,
            username: &self.config.mailbox,
            password: password.unwrap_or(&c.password),
        };
        let policy = DiscoveryPolicy {
            unrestricted_history: c.unrestricted_history,
            write: false,
            confirmed_combined: Some(&c.collection),
        };
        account
            .has_confirmed_combined_route(&policy, &c.collection)
            .then_some(CalendarSource {
                account,
                policy,
                authority: CalendarAuthority::Combined(&confirmed.claim),
                enrollment: &c.enrollment,
                collection: &c.collection,
                zone: &c.zone,
                availability: c.availability,
                details: c.details,
                location: c.details && c.location,
                tasks: confirmed.tasks.as_ref(),
                legacy_write_identity: None,
                write: c.details && c.write,
            })
    }
}
