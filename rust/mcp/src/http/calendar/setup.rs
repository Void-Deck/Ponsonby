// SPDX-License-Identifier: AGPL-3.0-only

//! Trusted picker enrollment, current policy and the one authorized calendar creation.

mod installed;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::{
    caldav::{CALENDAR_NAME, CalDavAccount, DiscoveryPolicy},
    calendar_claim::{
        CalendarChecks, CalendarClaim,
        attempts::{CalendarReferenceScope, Record},
        setup::{
            AttemptState, ExistingAuthority, ExistingPolicy, Files, SetupLock, SetupOperation,
            SetupStore,
        },
    },
    private_storage::PrivateDirectory,
    session_ledger::{
        calendar_consent::CalendarPermissions, mail_consent::CalendarEvidence, opaque_id,
    },
};

use super::{CalendarIdentity, Confirmed, Enrollment};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::http) struct Settings {
    state_dir: PathBuf,
    anchor_dir: PathBuf,
    store_id: String,
    policy_path: PathBuf,
    password_path: PathBuf,
}

pub(super) fn provided<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Settings>, D::Error> {
    crate::named_fields(deserializer).map(Some)
}

pub(crate) struct Setup {
    enrollment: Enrollment,
    files: Option<SetupStore>,
    policy: Option<Arc<LivePolicy>>,
    confirmed: OnceLock<Confirmed>,
}

pub(super) struct PolicyInput {
    file: PrivateDirectory,
    name: String,
}

impl PolicyInput {
    pub(super) fn open(path: &Path, uid: u32) -> Option<Self> {
        if path.components().collect::<PathBuf>() != path {
            return None;
        }
        Some(Self {
            file: PrivateDirectory::open(path.parent()?, uid).ok()?,
            name: path.file_name()?.to_str()?.to_owned(),
        })
    }

    pub(super) fn read(&self, limit: usize) -> Option<String> {
        let bytes = self.file.read_bounded(&self.name, limit).ok()??;
        String::from_utf8(bytes).ok()
    }
}

struct LivePolicy {
    operator: Arc<OperatorPolicy>,
    password_file: PolicyInput,
    password: String,
    allows_creation: bool,
}

struct OperatorPolicy {
    stock: Option<installed::StockPolicy>,
    file: PolicyInput,
    raw: String,
}

impl ExistingPolicy for OperatorPolicy {
    fn is_current(&self) -> bool {
        self.stock
            .as_ref()
            .is_none_or(installed::StockPolicy::is_current)
            && self.file.read(4096).as_deref() == Some(&self.raw)
    }
}

impl ExistingPolicy for LivePolicy {
    fn is_current(&self) -> bool {
        self.operator.is_current()
            && self
                .password_file
                .read(1026)
                .as_deref()
                .and_then(secret_line)
                == Some(&self.password)
    }
}

fn secret_line(text: &str) -> Option<&str> {
    let line = match text.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => text,
    };
    (!line.is_empty() && !line.contains(['\r', '\n', '\0'])).then_some(line)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Profile {
    version: u8,
    generation: String,
    mailbox: String,
    binding: String,
    #[serde(deserialize_with = "crate::named_fields")]
    policy: Picker,
    #[serde(default, deserialize_with = "present")]
    creation_store_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Picker {
    zone: String,
    availability: bool,
    details: bool,
    location: bool,
    write: bool,
    dav_history_days: u32,
    #[serde(default, deserialize_with = "present")]
    allow_creation: Option<bool>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

fn scope(config: &super::Settings) -> CalendarReferenceScope<'_> {
    CalendarReferenceScope {
        owner_id: &config.owner_id,
        connection_id: &config.connection_id,
        mailbox_id: &config.mailbox_id,
    }
}

pub(super) fn authenticated(key: &[u8; 32], fields: &impl Serialize) -> Option<String> {
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    Some(BASE64_URL_SAFE_NO_PAD.encode(hmac::sign(&key, &serde_json::to_vec(fields).ok()?)))
}

impl Profile {
    fn parse(raw: &str) -> Option<Self> {
        let mut document = serde_json::Deserializer::from_str(raw);
        let profile = crate::named_fields(&mut document).ok()?;
        document.end().ok()?;
        Some(profile)
    }
}

/// The old profile can resolve its own receipt keys after consent is revoked.
pub(super) struct LegacyCalendar {
    pub(super) identity: CalendarIdentity,
    policy: Arc<OperatorPolicy>,
    pub(super) store_id: String,
}

impl LegacyCalendar {
    pub(super) fn is_current(&self) -> bool {
        self.policy.is_current()
    }

    pub(super) fn operation(&self, store: &SetupStore, credential: &str) -> Option<SetupOperation> {
        store.operation(&self.policy.raw, credential)
    }

    pub(super) fn current_check(&self) -> impl Fn() -> bool + use<> {
        let policy = self.policy.clone();
        move || policy.is_current()
    }

    pub(super) fn tasks(
        &self,
        child: &str,
        claim: &CalendarClaim,
        limits: CalendarPermissions,
    ) -> Option<crate::stored_session::TaskIdentity> {
        let identity = &self.identity;
        let enrollment = combined_enrollment(identity, child, &self.policy.raw, claim.store_id())?;
        identity.task_identity(
            child,
            &enrollment,
            &identity.stock_enrollment(claim)?,
            limits.task_write,
            limits.task_delete,
        )
    }
}

fn combined_enrollment(
    identity: &CalendarIdentity,
    child: &str,
    policy: &str,
    store_id: &str,
) -> Option<String> {
    let path = format!("{}/Calendar/{child}/", identity.principal);
    authenticated(
        &identity.reference_key,
        &(
            "ponsonby/calendar/v1",
            identity.scope(),
            &identity.origin,
            path,
            "consent",
            policy,
            store_id,
        ),
    )
}

impl Setup {
    pub(super) fn legacy_calendar(&self, config: &super::Settings) -> Option<LegacyCalendar> {
        Some(LegacyCalendar {
            identity: CalendarIdentity::new(config, &self.enrollment.origin)?,
            policy: self.policy.as_ref()?.operator.clone(),
            store_id: self.files.as_ref()?.store_id().to_owned(),
        })
    }

    pub(super) fn calendar_checks(&self) -> Option<CalendarChecks> {
        self.files.as_ref().map(|store| store.checks.clone())
    }

    pub(in crate::http) fn open(enrollment: Enrollment, config: &super::Settings) -> Option<Self> {
        Self::open_with_stock(enrollment, config, None)
    }

    fn open_with_stock(
        mut enrollment: Enrollment,
        config: &super::Settings,
        stock: Option<installed::StockPolicy>,
    ) -> Option<Self> {
        let settings = enrollment.setup.take()?;
        if enrollment.creation.is_some()
            || !enrollment.enrollment.is_empty()
            || !enrollment.collection.is_empty()
        {
            return None;
        }
        let files = SetupStore::open(
            Files {
                state_dir: settings.state_dir.clone(),
                anchor_dir: settings.anchor_dir.clone(),
                store_id: settings.store_id.clone(),
            },
            config.uid,
            &config.reference_key,
            &config.mailbox,
        );
        let policy =
            Self::read_policy(&enrollment, config, settings, files.as_ref(), stock).map(Arc::new);
        let setup = Self {
            enrollment,
            files,
            policy,
            confirmed: OnceLock::new(),
        };
        if let Some((files, _, operation)) = setup.current_operation()
            && let Some(AttemptState::Confirmed(record)) = files.status(&operation)
            && let Some(child) = files.original_child(&record)
        {
            setup.bind_confirmed(config, files, &record, &child);
        }
        Some(setup)
    }

    fn read_policy(
        enrollment: &Enrollment,
        config: &super::Settings,
        settings: Settings,
        files: Option<&SetupStore>,
        stock: Option<installed::StockPolicy>,
    ) -> Option<LivePolicy> {
        let browser = config.browser.as_ref()?;
        if !enrollment.picker
            || !config.has_opaque_subject()
            || config.imap.username != config.mailbox
            || browser.origin != enrollment.origin
            || enrollment.password != config.imap.password
            || !enrollment.unrestricted_history
            || !super::valid_zone(&enrollment.zone)
        {
            return None;
        }
        let file = PolicyInput::open(&settings.policy_path, config.uid)?;
        let password_file = PolicyInput::open(&settings.password_path, config.uid)?;
        let raw = file.read(4096)?;
        let profile = Profile::parse(&raw)?;
        let binding = authenticated(
            &config.reference_key,
            &(
                "ponsonby/calendar-picker/v1",
                scope(config),
                &enrollment.origin,
                &config.mailbox,
            ),
        )?;
        let picker = profile.policy;
        let allows_creation = picker.allow_creation == Some(true);
        let store = files.filter(|store| store.is_current());
        let valid_creation = match picker.allow_creation {
            None => profile.creation_store_id.is_none(),
            Some(true) => {
                picker.write
                    && profile
                        .creation_store_id
                        .as_deref()
                        .zip(store.map(SetupStore::store_id))
                        .is_some_and(|(saved, current)| saved == current)
            }
            Some(false) => false,
        };
        let valid_rights =
            picker.details || (picker.availability && !picker.location && !picker.write);
        if profile.version != 2
            || profile.generation.len() != 43
            || !opaque_id(&profile.generation)
            || profile.binding != binding
            || profile.mailbox != config.mailbox
            || !valid_creation
            || !valid_rights
            || picker.write != enrollment.write
            || (picker.write && store.is_none())
            || picker.dav_history_days != 0
            || picker.zone != enrollment.zone
            || picker.details != enrollment.details
            || picker.availability != enrollment.availability
            || picker.location != enrollment.location
        {
            return None;
        }
        let policy = LivePolicy {
            operator: Arc::new(OperatorPolicy { stock, file, raw }),
            password_file,
            password: enrollment.password.clone(),
            allows_creation,
        };
        policy.is_current().then_some(policy)
    }

    fn current_operation(&self) -> Option<(&SetupStore, &Arc<LivePolicy>, SetupOperation)> {
        let files = self.files.as_ref()?;
        let policy = self.policy.as_ref()?;
        if !policy.allows_creation || !policy.is_current() {
            return None;
        }
        let operation = files.operation(&policy.operator.raw, &policy.password)?;
        Some((files, policy, operation))
    }

    fn account<'a>(
        &'a self,
        config: &'a super::Settings,
        password: Option<&'a str>,
    ) -> CalDavAccount<'a> {
        CalDavAccount {
            origin: &self.enrollment.origin,
            port: self.enrollment.port,
            roots: &self.enrollment.roots,
            username: &config.mailbox,
            password: password.unwrap_or(&self.enrollment.password),
        }
    }

    pub(in crate::http) fn existing_authority(&self) -> Option<ExistingAuthority<'_>> {
        Some(ExistingAuthority {
            policy: self.policy.as_deref()?,
            store: if self.enrollment.write {
                Some(self.files.as_ref()?)
            } else {
                None
            },
        })
    }

    pub(super) fn account_policy(&self) -> Option<super::account::PolicyValues> {
        let policy = self.policy.as_ref()?;
        let limits = CalendarPermissions {
            availability: self.enrollment.availability,
            details: self.enrollment.details,
            location: self.enrollment.details && self.enrollment.location,
            write: self.enrollment.details && self.enrollment.write,
            delete: self.enrollment.details && self.enrollment.write,
            task_read: self.enrollment.task_read,
            task_categories: self.enrollment.task_read,
            task_write: self.enrollment.task_write,
            task_delete: self.enrollment.task_delete,
        };
        Some(super::account::PolicyValues {
            current: policy.operator.clone(),
            revision: policy.operator.raw.clone(),
            zone: self.enrollment.zone.clone(),
            limits,
            allows_creation: policy.allows_creation,
            store_id: self.files.as_ref().map(|files| files.store_id().to_owned()),
        })
    }

    fn existing_is_current(&self) -> bool {
        self.existing_authority()
            .is_some_and(ExistingAuthority::is_current)
    }

    fn existing_enrollment(&self, config: &super::Settings, child: &str) -> Option<String> {
        let policy = self.policy.as_ref()?;
        let principal = crate::caldav::encoded_principal(&self.enrollment.origin, &config.mailbox)?;
        let path = format!("{principal}/Calendar/{child}/");
        authenticated(
            &config.reference_key,
            &(
                "ponsonby/calendar/v1",
                scope(config),
                &self.enrollment.origin,
                &path,
                "consent",
                &policy.operator.raw,
                self.existing_authority()?.store.map(SetupStore::store_id),
            ),
        )
    }

    fn confirmed_claim_for(
        &self,
        config: &super::Settings,
        child: &str,
    ) -> Option<Option<&CalendarClaim>> {
        if !self.policy.as_ref()?.allows_creation {
            return Some(None);
        }
        let (files, _, operation) = self.current_operation()?;
        match files.status(&operation)? {
            AttemptState::Confirmed(record) if files.matches(&record, child) => {
                self.bind_confirmed(config, files, &record, child)?;
                Some(Some(&self.confirmed()?.claim))
            }
            // A holder can turn off Show tasks without changing the native address.
            // Never downgrade its retired claim to an unrelated, untracked calendar.
            AttemptState::Retired(record) if files.matches(&record, child) => None,
            AttemptState::Unused
            | AttemptState::Retired(_)
            | AttemptState::Interrupted(_)
            | AttemptState::Finished(_)
            | AttemptState::Confirmed(_) => Some(None),
        }
    }

    pub(in crate::http) fn existing_choices(
        &self,
        config: &super::Settings,
        password: Option<&str>,
        target: Option<&str>,
        issues: Option<&mut super::CalendarIssues>,
        current: impl Fn() -> bool,
    ) -> Vec<CalendarEvidence> {
        let current = || current() && self.existing_is_current();
        let policy = DiscoveryPolicy {
            unrestricted_history: self.enrollment.unrestricted_history,
            write: self.enrollment.write,
            confirmed_combined: None,
        };
        let account = self.account(config, password);
        let Ok(choices) =
            tokio::runtime::Handle::current().block_on(account.discover(policy, current))
        else {
            if let Some(issues) = issues {
                issues.insert(crate::caldav::CalendarIssue::Metadata);
            }
            return Vec::new();
        };
        if let Some(issues) = issues {
            issues.extend(choices.issues);
        }
        let candidates: Vec<_> = choices
            .options
            .into_iter()
            .filter(|choice| {
                !choice.combined && target.is_none_or(|target| target == choice.collection)
            })
            .collect();
        let mut interrupted = Default::default();
        if target.is_none()
            && let Some(files) = &self.files
        {
            match files
                .interrupted_children(candidates.iter().map(|choice| choice.collection.as_str()))
            {
                Some(children) => interrupted = children,
                None if self.enrollment.write => return Vec::new(),
                None => {}
            }
        }
        candidates
            .into_iter()
            .filter_map(|choice| {
                let claim = self.confirmed_claim_for(config, &choice.collection)?;
                if target.is_some() || claim.is_some() || interrupted.contains(&choice.collection) {
                    let observation = match claim {
                        Some(claim) => Some(claim.begin_read()?),
                        None => None,
                    };
                    let active = || {
                        current() && claim.is_none_or(|claim| claim.with_current(|active| active))
                    };
                    let missing = || {
                        if let Some(observation) = &observation {
                            observation.retire();
                        }
                    };
                    tokio::runtime::Handle::current().block_on(
                        account.verify_existing_target(&choice, policy, &active, &missing),
                    )?;
                }
                Some(CalendarEvidence {
                    name: choice.name,
                    ceiling: CalendarPermissions {
                        availability: self.enrollment.availability,
                        details: self.enrollment.details,
                        location: self.enrollment.location,
                        write: self.enrollment.write,
                        delete: self.enrollment.write && choice.deletable,
                        ..CalendarPermissions::default()
                    },
                    enrollment: self.existing_enrollment(config, &choice.collection)?,
                    collection: choice.collection,
                    combined: false,
                    requires_creation_claim: claim.is_some(),
                    stock: None,
                })
            })
            .collect()
    }

    pub(in crate::http) fn existing_selection_replaced(
        &self,
        config: &super::Settings,
        enrollment: &str,
        collection: &str,
    ) -> bool {
        self.existing_enrollment(config, collection)
            .is_some_and(|current| current != enrollment && self.existing_is_current())
    }

    pub(in crate::http) fn existing_source<'a>(
        &'a self,
        config: &'a super::Settings,
        password: Option<&'a str>,
        enrollment: &'a str,
        collection: &'a str,
    ) -> Option<crate::stored_session::CalendarSource<'a>> {
        use crate::stored_session::{CalendarAuthority, CalendarSource};
        if self.existing_enrollment(config, collection).as_deref() != Some(enrollment)
            || !self.existing_is_current()
        {
            return None;
        }
        Some(CalendarSource {
            account: self.account(config, password),
            policy: DiscoveryPolicy {
                unrestricted_history: self.enrollment.unrestricted_history,
                write: false,
                confirmed_combined: None,
            },
            authority: CalendarAuthority::Existing {
                access: self.existing_authority()?,
                claim: self.confirmed_claim_for(config, collection)?,
            },
            enrollment,
            collection,
            zone: &self.enrollment.zone,
            availability: self.enrollment.availability,
            details: self.enrollment.details,
            location: self.enrollment.location,
            tasks: None,
            legacy_write_identity: None,
            write: self.enrollment.write,
        })
    }

    pub(in crate::http) fn confirmed(&self) -> Option<&Confirmed> {
        self.confirmed.get()
    }

    fn bind_confirmed(
        &self,
        config: &super::Settings,
        files: &SetupStore,
        record: &Record,
        child: &str,
    ) -> Option<()> {
        if let Some(confirmed) = self.confirmed() {
            return (confirmed.enrollment.collection == child).then_some(());
        }
        let policy = self.policy.as_ref()?.clone();
        let mut enrollment = self.enrollment.clone();
        let identity = CalendarIdentity::new(config, &enrollment.origin)?;
        enrollment.enrollment =
            combined_enrollment(&identity, child, &policy.operator.raw, files.store_id())?;
        enrollment.collection = child.to_owned();
        let claim = files.claim(
            record,
            child,
            config.uid,
            &config.reference_key,
            &config.mailbox,
            Arc::new(move || policy.is_current()),
        )?;
        let enrolled = self
            .confirmed
            .get_or_init(|| enrollment.bind(config, claim));
        (enrolled.enrollment.collection == child).then_some(())
    }

    /// Prepare any confirmed binding before the browser qualifies its choices.
    pub(in crate::http) fn creation_offer(
        &self,
        config: &super::Settings,
        password: Option<&str>,
        browser_current: &impl Fn() -> bool,
    ) -> Option<String> {
        let (files, policy, operation) = self.current_operation()?;
        let current = || browser_current() && policy.is_current();
        if !current() {
            return None;
        }
        let account = self.account(config, password);
        let runtime = tokio::runtime::Handle::current();
        match files.status(&operation)? {
            AttemptState::Unused => (runtime.block_on(account.can_create_calendar(&current))
                == Some(true))
            .then_some(operation.binding),
            AttemptState::Confirmed(record) => {
                let child = files.original_child(&record).or_else(|| {
                    runtime.block_on(
                        account.find_setup_child(|child| files.matches(&record, child), &current),
                    )
                })?;
                self.bind_confirmed(config, files, &record, &child)?;
                None
            }
            AttemptState::Interrupted(_) | AttemptState::Retired(_) | AttemptState::Finished(_) => {
                None
            }
        }
    }

    /// A repaired collection resolves only the warning for its exact target.
    /// This comparison has no effect on the claim phase or creation authority.
    pub(in crate::http) fn needs_inspection(&self, observed: &[CalendarEvidence]) -> bool {
        let Some(files) = &self.files else {
            return false;
        };
        let verified = if self.existing_is_current() {
            observed
        } else {
            &[]
        };
        if files.has_interrupted(verified.iter().map(|choice| choice.collection.as_str()))
            == Some(true)
        {
            return true;
        }
        let Some((_, _, operation)) = self.current_operation() else {
            return false;
        };
        match files.status(&operation) {
            Some(AttemptState::Unused) => false,
            Some(
                AttemptState::Confirmed(record)
                | AttemptState::Interrupted(record)
                | AttemptState::Retired(record)
                | AttemptState::Finished(record),
            ) => !verified
                .iter()
                .any(|choice| files.matches(&record, &choice.collection)),
            None => true,
        }
    }

    pub(in crate::http) fn lock(
        &self,
        config: &super::Settings,
        password: Option<&str>,
        binding: &str,
        browser_current: &impl Fn() -> bool,
    ) -> Option<CreationPermit<'_>> {
        let (files, policy, operation) = self.current_operation()?;
        if operation.binding != binding {
            return None;
        }
        let lock = files.lock()?;
        let current = || browser_current() && policy.is_current() && lock.is_current();
        if !matches!(files.status(&operation)?, AttemptState::Unused)
            || tokio::runtime::Handle::current()
                .block_on(self.account(config, password).can_create_calendar(&current))
                != Some(true)
        {
            return None;
        }
        current().then_some(CreationPermit {
            files,
            operation,
            lock,
            policy,
        })
    }

    pub(in crate::http) fn create(
        &self,
        config: &super::Settings,
        password: Option<&str>,
        permit: CreationPermit<'_>,
        browser_current: &impl Fn() -> bool,
    ) -> Option<()> {
        let CreationPermit {
            files,
            operation,
            lock,
            policy,
        } = permit;
        let current = || browser_current() && policy.is_current() && lock.is_current();
        let (mut record, child) = lock.reserve(&operation, &current)?;
        let account = self.account(config, password);
        let runtime = tokio::runtime::Handle::current();
        let dispatch = || current() && files.is_pending(&record);
        runtime.block_on(account.create_calendar(&child, &dispatch))?;
        lock.confirm(&mut record, &current)?;
        drop(lock);
        self.bind_confirmed(config, files, &record, &child)
    }

    pub(in crate::http) fn created_choice(
        calendar: &crate::session_ledger::mail_consent::CalendarEvidence,
    ) -> bool {
        calendar.name == CALENDAR_NAME
    }
}

pub(in crate::http) struct CreationPermit<'a> {
    files: &'a SetupStore,
    operation: SetupOperation,
    lock: SetupLock<'a>,
    policy: &'a LivePolicy,
}
