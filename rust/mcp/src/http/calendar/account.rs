// SPDX-License-Identifier: AGPL-3.0-only

//! Calendar authority for a verified Mailcow account and its independent consent.

mod installation;
mod review;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
};

use ring::hmac;
use rustls::RootCertStore;

use super::{
    mac,
    setup::{LegacyCalendar, authenticated},
};
use crate::{
    caldav::{CalDavAccount, DiscoveryPolicy, encoded_principal},
    calendar_claim::{
        CalendarChecks, CalendarClaim,
        attempts::Record,
        setup::{
            AttemptState, ExistingAuthority, ExistingPolicy, Files, SetupOperation, SetupStore,
        },
    },
    session_ledger::{
        calendar_consent::{AccountCalendarGrant, AccountSelection, CalendarPermissions},
        opaque_id,
    },
    stored_session::{CalendarAuthority, CalendarSource, TaskIdentity},
};

pub use installation::{initialize_account_calendar_storage, prepare_account_calendar_policy};
pub(in crate::http) use review::{AccountCalendarReview, Selection};

pub(super) const POLICY_NAME: &str = "account-calendars.json";

pub(super) struct PolicyValues {
    pub(super) current: Arc<dyn ExistingPolicy + Send + Sync>,
    pub(super) revision: String,
    pub(super) zone: String,
    pub(super) limits: CalendarPermissions,
    pub(super) allows_creation: bool,
    pub(super) store_id: Option<String>,
}

pub(in crate::http) struct AccountSetup {
    uid: u32,
    origin: String,
    roots: RootCertStore,
    policy: Arc<dyn ExistingPolicy + Send + Sync>,
    revision: String,
    zone: String,
    limits: CalendarPermissions,
    allows_creation: bool,
    mailbox_owners: bool,
    storage: Option<SetupStore>,
    legacy: Option<LegacyCalendar>,
    // Concurrent sessions for one managed collection must share its observation gate.
    claims: Mutex<BTreeMap<String, Weak<CalendarClaim>>>,
}

struct Account<'a> {
    setup: &'a AccountSetup,
    mailbox: &'a str,
    password: &'a str,
    principal: String,
    key: [u8; 32],
    store: Option<SetupStore>,
    legacy: Option<LegacyAccount<'a>>,
}

struct LegacyAccount<'a> {
    calendar: &'a LegacyCalendar,
    store: SetupStore,
}

struct LegacyAttempt<'a> {
    account: &'a LegacyAccount<'a>,
    operation: SetupOperation,
    state: AttemptState,
    has_other_attempts: bool,
}

struct ManagedAttempts<'a> {
    current: Option<(&'a SetupStore, AttemptState)>,
    legacy: Option<LegacyAttempt<'a>>,
}

enum ManagedClaim {
    Account(Arc<CalendarClaim>),
    Legacy(Arc<CalendarClaim>),
}

impl ManagedClaim {
    fn claim(&self) -> &CalendarClaim {
        match self {
            Self::Account(claim) | Self::Legacy(claim) => claim,
        }
    }
}

pub(in crate::http) struct AccountCalendarAccess<'a> {
    account: Account<'a>,
    target: &'a AccountSelection,
    claim: Option<ManagedClaim>,
    tasks: Option<TaskIdentity>,
}

const MANAGED_SETUP: &str = "ponsonby/account-calendar-setup/v1";

impl AccountSetup {
    /// The verified DAV profile supplies the timezone and history guarantees.
    /// Editing and task receipts also require the paired private stores.
    fn use_mailbox_permissions(&mut self) {
        let has_receipt_storage = self.storage.is_some();
        self.limits = CalendarPermissions {
            availability: true,
            details: true,
            location: true,
            write: has_receipt_storage,
            delete: has_receipt_storage,
            task_read: has_receipt_storage,
            task_categories: has_receipt_storage,
            task_write: has_receipt_storage,
            task_delete: has_receipt_storage,
        };
        self.allows_creation = has_receipt_storage;
    }

    pub(super) fn calendar_checks(&self) -> Option<CalendarChecks> {
        self.storage.as_ref().map(|store| store.checks.clone())
    }

    fn account<'a>(
        &'a self,
        reference_key: &[u8; 32],
        mailbox: &'a str,
        password: &'a str,
    ) -> Option<Account<'a>> {
        if !self.policy.is_current() {
            return None;
        }
        let principal = encoded_principal(&self.origin, mailbox)?;
        // Preserve the same account's receipts across credential rotation with
        // a distinct key even for a holder in an upgraded installation.
        let key = hmac::Key::new(hmac::HMAC_SHA256, reference_key);
        let identity = serde_json::to_vec(&(MANAGED_SETUP, &self.origin, &principal)).ok()?;
        let key: [u8; 32] = hmac::sign(&key, &identity).as_ref().try_into().ok()?;
        let store = match &self.storage {
            Some(storage) => Some(storage.for_mailbox(&key, mailbox)?),
            None => None,
        };
        // Every caller supplies the verified account's mailbox. The legacy
        // scope was keyed with the original installation's spelling.
        let legacy = if let Some(calendar) = self
            .legacy
            .as_ref()
            .filter(|calendar| calendar.identity.mailbox.eq_ignore_ascii_case(mailbox))
        {
            if !calendar.is_current() {
                return None;
            }
            let original = &calendar.identity;
            let storage = self.storage.as_ref()?;
            if storage.store_id() != calendar.store_id || original.reference_key != *reference_key {
                return None;
            }
            Some(LegacyAccount {
                calendar,
                store: storage.for_mailbox(reference_key, &original.mailbox)?,
            })
        } else {
            None
        };
        Some(Account {
            setup: self,
            mailbox,
            password,
            principal,
            key,
            store,
            legacy,
        })
    }

    /// Compare an approved selection with verified local configuration only.
    /// A missing profile, unavailable store or failed policy read proves nothing.
    pub(in crate::http) fn selection_replaced(
        &self,
        reference_key: &[u8; 32],
        mailbox: &str,
        password: &str,
        grant: &AccountCalendarGrant,
    ) -> bool {
        let Some(target) = grant.selected.as_ref().filter(|target| target.is_valid()) else {
            return false;
        };
        self.account(reference_key, mailbox, password)
            .and_then(|account| account.enrollment(&target.collection, target.combined))
            .is_some_and(|current| current != target.enrollment && self.installation_current())
    }

    pub(in crate::http) fn access<'a>(
        &'a self,
        reference_key: &[u8; 32],
        mailbox: &'a str,
        password: &'a str,
        grant: &'a AccountCalendarGrant,
    ) -> Option<AccountCalendarAccess<'a>> {
        let target = grant.selected.as_ref().filter(|target| target.is_valid())?;
        let account = self.account(reference_key, mailbox, password)?;
        if account.enrollment(&target.collection, target.combined)? != target.enrollment
            || !self.limits.permits(target.permissions)
        {
            return None;
        }
        let attempts = account.attempts()?;
        let claim = account.target_claim(&attempts, &target.collection)?;
        let tasks =
            if target.combined {
                match claim.as_ref()? {
                    ManagedClaim::Account(claim) => account.task_identity(claim, target),
                    ManagedClaim::Legacy(claim) => account.legacy.as_ref()?.calendar.tasks(
                        &target.collection,
                        claim,
                        self.limits,
                    ),
                }
                .filter(|_| self.limits.task_read)
            } else {
                None
            };
        Some(AccountCalendarAccess {
            account,
            target,
            claim,
            tasks,
        })
    }
}

impl Account<'_> {
    fn is_current(&self) -> bool {
        self.setup.policy.is_current()
            && self
                .legacy
                .as_ref()
                .is_none_or(|legacy| legacy.calendar.is_current())
    }

    fn provider(&self) -> CalDavAccount<'_> {
        CalDavAccount {
            origin: &self.setup.origin,
            port: 1443,
            roots: &self.setup.roots,
            username: self.mailbox,
            password: self.password,
        }
    }

    fn enrollment(&self, child: &str, combined: bool) -> Option<String> {
        authenticated(
            &self.key,
            &(
                "ponsonby/account-calendar/v1",
                &self.setup.revision,
                &self.principal,
                child,
                combined,
                self.store.as_ref().map(SetupStore::store_id),
            ),
        )
    }

    fn status(&self, store: &SetupStore) -> Option<AttemptState> {
        store.status(&store.operation(MANAGED_SETUP, self.password)?)
    }

    fn attempts(&self) -> Option<ManagedAttempts<'_>> {
        let current = match &self.store {
            Some(store) => Some((store, self.status(store)?)),
            None => None,
        };
        let legacy = match &self.legacy {
            Some(account) => {
                let store = &account.store;
                let operation = account.calendar.operation(store, self.password)?;
                let state = store.status(&operation)?;
                let has_other_attempts = store.other_attempt_exists(&operation, None)?;
                Some(LegacyAttempt {
                    account,
                    operation,
                    state,
                    has_other_attempts,
                })
            }
            None => None,
        };
        Some(ManagedAttempts { current, legacy })
    }

    fn legacy_allows_creation(&self) -> Option<bool> {
        let Some(legacy) = &self.legacy else {
            return Some(true);
        };
        let store = &legacy.store;
        let operation = legacy.calendar.operation(store, self.password)?;
        Some(
            legacy.calendar.is_current()
                && matches!(store.status(&operation)?, AttemptState::Unused)
                && !store.other_attempt_exists(&operation, None)?,
        )
    }

    fn claim(
        &self,
        store: &SetupStore,
        record: &Record,
        child: &str,
        legacy: Option<&LegacyCalendar>,
    ) -> Option<Arc<CalendarClaim>> {
        let mut claims = self.setup.claims.lock().ok()?;
        if let Some(claim) = claims.get(&record.reference).and_then(Weak::upgrade) {
            return Some(claim);
        }
        claims.retain(|_, claim| claim.strong_count() != 0);
        let policy = self.setup.policy.clone();
        let legacy_is_current = legacy.map(LegacyCalendar::current_check);
        let (key, mailbox) = legacy.map_or((&self.key, self.mailbox), |calendar| {
            (
                &calendar.identity.reference_key,
                calendar.identity.mailbox.as_str(),
            )
        });
        let claim = Arc::new(store.claim(
            record,
            child,
            self.setup.uid,
            key,
            mailbox,
            Arc::new(move || {
                policy.is_current() && legacy_is_current.as_ref().is_none_or(|check| check())
            }),
        )?);
        if !store.is_current() {
            return None;
        }
        claims.insert(record.reference.clone(), Arc::downgrade(&claim));
        Some(claim)
    }

    fn target_claim(
        &self,
        attempts: &ManagedAttempts<'_>,
        child: &str,
    ) -> Option<Option<ManagedClaim>> {
        if let Some(legacy) = &attempts.legacy {
            let store = &legacy.account.store;
            if legacy.has_other_attempts
                && store.other_attempt_exists(&legacy.operation, Some(child))?
            {
                return None;
            }
            if let Some(record) = Self::target_record(store, &legacy.state, child)? {
                return self
                    .claim(store, record, child, Some(legacy.account.calendar))
                    .map(|claim| Some(ManagedClaim::Legacy(claim)));
            }
        }
        let Some((store, state)) = &attempts.current else {
            return Some(None);
        };
        match Self::target_record(store, state, child)? {
            Some(record) => self
                .claim(store, record, child, None)
                .map(|claim| Some(ManagedClaim::Account(claim))),
            None => Some(None),
        }
    }

    fn target_record<'a>(
        store: &SetupStore,
        attempt: &'a AttemptState,
        child: &str,
    ) -> Option<Option<&'a Record>> {
        match attempt {
            AttemptState::Confirmed(record) if store.matches(record, child) => Some(Some(record)),
            AttemptState::Interrupted(record)
            | AttemptState::Retired(record)
            | AttemptState::Finished(record)
                if store.matches(record, child) =>
            {
                None
            }
            AttemptState::Unused
            | AttemptState::Confirmed(_)
            | AttemptState::Interrupted(_)
            | AttemptState::Retired(_)
            | AttemptState::Finished(_) => Some(None),
        }
    }

    fn task_identity(
        &self,
        claim: &CalendarClaim,
        target: &AccountSelection,
    ) -> Option<TaskIdentity> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let list_ref = mac(
            &key,
            &[
                "ponsonby/account-task-list/v1",
                &self.principal,
                &target.collection,
                claim.store_id(),
            ],
        )?;
        let note_scope = mac(&key, &["ponsonby/account-task-notes/v1", &list_ref])?;
        let claim_scope = mac(&key, &["ponsonby/task-notes/v1", &note_scope, "collection"])?;
        Some(TaskIdentity {
            list_ref,
            note_scope,
            claim_scope,
            write: self.setup.limits.task_write,
            delete: self.setup.limits.task_delete,
        })
    }
}

impl AccountCalendarAccess<'_> {
    pub(in crate::http) fn source(&self) -> CalendarSource<'_> {
        let setup = self.account.setup;
        let target = self.target;
        let claim = self.claim.as_ref().map(ManagedClaim::claim);
        let authority = match claim.filter(|_| target.combined) {
            Some(claim) => CalendarAuthority::Combined(claim),
            None => CalendarAuthority::Existing {
                access: ExistingAuthority {
                    policy: setup.policy.as_ref(),
                    store: self.account.store.as_ref(),
                },
                claim,
            },
        };
        CalendarSource {
            account: self.account.provider(),
            authority,
            policy: DiscoveryPolicy {
                unrestricted_history: true,
                write: false,
                confirmed_combined: target.combined.then_some(&target.collection),
            },
            enrollment: &target.enrollment,
            collection: &target.collection,
            zone: &setup.zone,
            availability: setup.limits.availability,
            details: setup.limits.details,
            location: setup.limits.location,
            write: setup.limits.write,
            tasks: self.tasks.as_ref(),
            legacy_write_identity: self
                .account
                .legacy
                .as_ref()
                .map(|legacy| legacy.calendar.identity.attempt_identity()),
        }
    }
}
