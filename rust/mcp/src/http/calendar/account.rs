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
use serde::{Deserialize, Serialize};

use super::{mac, setup::authenticated};
use crate::{
    caldav::{CalDavAccount, DiscoveryPolicy, encoded_principal, selectable_collection},
    calendar_claim::{
        CalendarClaim,
        attempts::Record,
        setup::{AttemptState, ExistingAuthority, ExistingPolicy, Files, SetupStore},
    },
    session_ledger::{CalendarChoice, calendar_consent::CalendarPermissions, opaque_id},
    stored_session::{CalendarAuthority, CalendarSource, TaskIdentity},
};

pub use installation::initialize_account_calendar_storage;
pub(in crate::http) use review::{AccountCalendarReview, Selection};

pub(super) const POLICY_NAME: &str = "account-calendars.json";

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountCalendarGrant {
    selected: Option<Target>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    enrollment: String,
    collection: String,
    combined: bool,
    permissions: CalendarPermissions,
}

impl AccountCalendarGrant {
    pub(crate) fn is_empty(&self) -> bool {
        self.selected.is_none()
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.selected.as_ref().is_none_or(Target::is_valid)
    }

    pub(crate) fn choice(&self) -> Option<CalendarChoice<'_>> {
        let target = self.selected.as_ref().filter(|target| target.is_valid())?;
        let rights = target.permissions;
        Some(CalendarChoice {
            enrollment: &target.enrollment,
            collection: &target.collection,
            combined: target.combined,
            availability: rights.availability,
            details: rights.details,
            location: rights.location,
            write: rights.write,
            delete: rights.delete,
            task_categories: rights.task_read.then_some(rights.task_categories),
            task_write: rights.task_write,
            task_delete: rights.task_delete,
        })
    }
}

impl Target {
    fn is_valid(&self) -> bool {
        self.enrollment.len() == 43
            && opaque_id(&self.enrollment)
            && selectable_collection(&self.collection)
            && self.permissions != CalendarPermissions::default()
            && self.permissions.valid(self.combined)
    }
}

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
    files: Option<Files>,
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
}

pub(in crate::http) struct AccountCalendarAccess<'a> {
    account: Account<'a>,
    target: &'a Target,
    claim: Option<Arc<CalendarClaim>>,
    tasks: Option<TaskIdentity>,
}

const MANAGED_SETUP: &str = "ponsonby/account-calendar-setup/v1";

impl AccountSetup {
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
        let store = match &self.files {
            Some(files) => Some(SetupStore::open(files.clone(), self.uid, &key, mailbox)?),
            None => None,
        };
        Some(Account {
            setup: self,
            mailbox,
            password,
            principal,
            key,
            store,
        })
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
        let claim = account.target_claim(&target.collection)?;
        let tasks = if target.combined {
            let claim = claim.as_deref()?;
            self.limits
                .task_read
                .then(|| account.task_identity(claim, target))
                .flatten()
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

    fn claim(
        &self,
        store: &SetupStore,
        record: &Record,
        child: &str,
    ) -> Option<Arc<CalendarClaim>> {
        let mut claims = self.setup.claims.lock().ok()?;
        if let Some(claim) = claims.get(&record.reference).and_then(Weak::upgrade) {
            return Some(claim);
        }
        claims.retain(|_, claim| claim.strong_count() != 0);
        let policy = self.setup.policy.clone();
        let claim = Arc::new(store.claim(
            record,
            child,
            self.setup.uid,
            &self.key,
            self.mailbox,
            Arc::new(move || policy.is_current()),
        )?);
        claims.insert(record.reference.clone(), Arc::downgrade(&claim));
        Some(claim)
    }

    fn target_claim(&self, child: &str) -> Option<Option<Arc<CalendarClaim>>> {
        let Some(store) = &self.store else {
            return Some(None);
        };
        self.claim_in_attempt(store, &self.status(store)?, child)
    }

    fn claim_in_attempt(
        &self,
        store: &SetupStore,
        attempt: &AttemptState,
        child: &str,
    ) -> Option<Option<Arc<CalendarClaim>>> {
        match attempt {
            AttemptState::Confirmed(record) if store.matches(record, child) => {
                self.claim(store, record, child).map(Some)
            }
            AttemptState::Interrupted(record)
            | AttemptState::Retired(record)
            | AttemptState::Finished(record)
                if store.matches(record, child) =>
            {
                None
            }
            _ => Some(None),
        }
    }

    fn task_identity(&self, claim: &CalendarClaim, target: &Target) -> Option<TaskIdentity> {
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
        let claim = self.claim.as_deref();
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
        }
    }
}
