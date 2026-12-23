// SPDX-License-Identifier: AGPL-3.0-only

//! Read eligible account calendars and require a separate action for creation.

use std::collections::BTreeSet;

use tokio::runtime::Handle;

use super::{
    Account, AccountCalendarGrant, AccountSelection, AccountSetup, AttemptState,
    CalendarPermissions, DiscoveryPolicy, MANAGED_SETUP, authenticated, opaque_id,
};
use crate::caldav::{CalendarChoice, CalendarIssue};

#[derive(Default)]
pub(in crate::http) struct AccountCalendarReview {
    pub(in crate::http) calendars: Vec<OfferedCalendar>,
    pub(in crate::http) creation: Option<String>,
    pub(in crate::http) creation_interrupted: bool,
    pub(in crate::http) issues: BTreeSet<CalendarIssue>,
}

pub(in crate::http) struct OfferedCalendar {
    pub(in crate::http) id: String,
    pub(in crate::http) name: String,
    pub(in crate::http) ceiling: CalendarPermissions,
    native: CalendarChoice,
    enrollment: String,
}

pub(in crate::http) struct Selection {
    id: String,
    permissions: CalendarPermissions,
}

impl Selection {
    pub(in crate::http) fn new(id: String, permissions: CalendarPermissions) -> Option<Self> {
        (id.len() == 43
            && opaque_id(&id)
            && permissions != CalendarPermissions::default()
            && permissions.valid(true))
        .then_some(Self { id, permissions })
    }

    pub(in crate::http) fn id(&self) -> &str {
        &self.id
    }
}

impl AccountSetup {
    pub(in crate::http) fn is_enabled(&self) -> bool {
        self.limits != CalendarPermissions::default() && self.policy.is_current()
    }

    pub(in crate::http) fn review(
        &self,
        reference_key: &[u8; 32],
        mailbox: &str,
        password: &str,
        current: &impl Fn() -> bool,
    ) -> AccountCalendarReview {
        if !self.is_enabled() {
            return AccountCalendarReview::default();
        }
        let Some(account) = self.account(reference_key, mailbox, password) else {
            return AccountCalendarReview {
                issues: BTreeSet::from([CalendarIssue::Metadata]),
                ..Default::default()
            };
        };
        let current = || self.policy.is_current() && current();
        let mut review = account.discover(&current);
        if self.allows_creation
            && !review.creation_interrupted
            && (review.calendars.is_empty()
                || self.limits.task_read && !review.calendars.iter().any(|c| c.native.combined))
        {
            review.creation = account.creation_offer(&current);
        }
        review
    }

    pub(in crate::http) fn approve(
        &self,
        reference_key: &[u8; 32],
        mailbox: &str,
        password: &str,
        selection: &Selection,
        current: &impl Fn() -> bool,
    ) -> Option<AccountCalendarGrant> {
        let account = self.account(reference_key, mailbox, password)?;
        let current = || self.policy.is_current() && current();
        let offer = account
            .discover(&current)
            .calendars
            .into_iter()
            .find(|choice| choice.id == selection.id)?;
        if !offer.ceiling.permits(selection.permissions)
            || !selection.permissions.valid(offer.native.combined)
        {
            return None;
        }
        if !offer.native.combined {
            // Recheck the exact child instead of authorizing from home metadata alone.
            let claim = account.target_claim(&offer.native.collection)?;
            let observation = claim.as_ref().map(|claim| claim.begin_read());
            if observation.as_ref().is_some_and(Option::is_none) {
                return None;
            }
            let verified = || {
                current()
                    && claim
                        .as_ref()
                        .is_none_or(|claim| claim.with_current(|active| active))
            };
            Handle::current().block_on(account.provider().verify_existing_target(
                &offer.native,
                account.discovery_policy(None),
                &verified,
                &|| {
                    if let Some(read) = observation.as_ref().and_then(Option::as_ref) {
                        read.retire();
                    }
                },
            ))?;
        }
        current().then_some(AccountCalendarGrant {
            selected: Some(AccountSelection {
                enrollment: offer.enrollment,
                collection: offer.native.collection,
                combined: offer.native.combined,
                permissions: selection.permissions,
            }),
        })
    }

    pub(in crate::http) fn create(
        &self,
        reference_key: &[u8; 32],
        mailbox: &str,
        password: &str,
        binding: &str,
        current: &impl Fn() -> bool,
    ) -> Option<()> {
        if !self.allows_creation {
            return None;
        }
        let account = self.account(reference_key, mailbox, password)?;
        let store = account.store.as_ref()?;
        let operation = store.operation(MANAGED_SETUP, password)?;
        if account.creation_binding(&operation.binding)? != binding {
            return None;
        }
        let lock = store.lock()?;
        let current = || current() && self.policy.is_current() && lock.is_current();
        let provider = account.provider();
        let runtime = Handle::current();
        if !matches!(store.status(&operation)?, AttemptState::Unused)
            || runtime.block_on(provider.can_provision_calendar(self.limits.task_read, &current))
                != Some(true)
        {
            return None;
        }
        let (mut attempt, child) = lock.reserve(&operation, &current)?;
        let dispatch = || current() && store.is_pending(&attempt);
        runtime.block_on(provider.create_calendar(&child, &dispatch))?;
        lock.confirm(&mut attempt, &current)
    }
}

impl Account<'_> {
    fn discovery_policy<'a>(&self, managed: Option<&'a str>) -> DiscoveryPolicy<'a> {
        DiscoveryPolicy {
            unrestricted_history: true,
            write: self.setup.limits.write || self.setup.limits.task_write,
            confirmed_combined: managed,
        }
    }

    fn discover(&self, current: &impl Fn() -> bool) -> AccountCalendarReview {
        let mut review = AccountCalendarReview::default();
        let attempt = if let Some(store) = &self.store {
            let Some(attempt) = self.status(store) else {
                review.issues.insert(CalendarIssue::Metadata);
                return review;
            };
            Some((store, attempt))
        } else {
            None
        };
        review.creation_interrupted = attempt.as_ref().is_some_and(|(_, attempt)| {
            matches!(
                attempt,
                AttemptState::Interrupted(_) | AttemptState::Finished(_)
            )
        });
        let managed = match &attempt {
            Some((store, AttemptState::Confirmed(record))) => store.original_child(record),
            _ => None,
        };
        let runtime = Handle::current();
        let provider = self.provider();
        let policy = self.discovery_policy(managed.as_deref());
        let Ok(home) = runtime.block_on(provider.discover(policy, current)) else {
            review.issues.insert(CalendarIssue::Metadata);
            return review;
        };
        review.issues = home.issues;
        review.calendars = home
            .options
            .into_iter()
            .filter_map(|native| {
                let claim = match &attempt {
                    Some((store, attempt)) => {
                        self.claim_in_attempt(store, attempt, &native.collection)?
                    }
                    None => None,
                };
                let mut ceiling = self.setup.limits;
                ceiling.delete &= native.deletable;
                if native.combined {
                    let claim = claim.as_deref()?;
                    let active = || current() && claim.with_current(|active| active);
                    let (name, writable, deletable) = runtime.block_on(
                        provider.verify_consent_target(policy, &native.collection, &active),
                    )?;
                    let observation = claim.begin_read()?;
                    runtime.block_on(provider.verify_setup_target(
                        &native.collection,
                        &active,
                        &|| observation.retire(),
                    ))?;
                    if name != native.name {
                        return None;
                    }
                    ceiling.write &= writable;
                    ceiling.delete &= ceiling.write && deletable;
                    ceiling.task_write &= writable;
                    ceiling.task_delete &= ceiling.task_write && deletable;
                } else {
                    ceiling.task_read = false;
                    ceiling.task_categories = false;
                    ceiling.task_write = false;
                    ceiling.task_delete = false;
                }
                if ceiling == CalendarPermissions::default() || !current() {
                    return None;
                }
                let enrollment = self.enrollment(&native.collection, native.combined)?;
                let id = authenticated(
                    &self.key,
                    &(
                        "ponsonby/account-calendar-offer/v1",
                        &enrollment,
                        &native.name,
                        ceiling,
                    ),
                )?;
                Some(OfferedCalendar {
                    id,
                    name: native.name.clone(),
                    native,
                    ceiling,
                    enrollment,
                })
            })
            .collect();
        review
    }

    fn creation_binding(&self, operation_binding: &str) -> Option<String> {
        authenticated(
            &self.key,
            &(MANAGED_SETUP, &self.setup.revision, operation_binding),
        )
    }

    fn creation_offer(&self, current: &impl Fn() -> bool) -> Option<String> {
        let store = self.store.as_ref().filter(|store| store.is_current())?;
        if !matches!(self.status(store)?, AttemptState::Unused)
            || Handle::current().block_on(
                self.provider()
                    .can_provision_calendar(self.setup.limits.task_read, current),
            ) != Some(true)
        {
            return None;
        }
        self.creation_binding(&store.operation(MANAGED_SETUP, self.password)?.binding)
    }
}
