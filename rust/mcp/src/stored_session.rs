// SPDX-License-Identifier: AGPL-3.0-only

//! Authorize one request using the existing Mailcow holder and operator stores.
//! The caller verifies the signed access token and supplies one enrollment.

mod appointments;
#[cfg(test)]
mod completion_tests;
mod drafts;
mod folders;
mod listing;
mod message;
pub(crate) mod notifications;
mod read_state;
mod search;
mod tasks;

use crate::session_ledger::FolderChoice;
pub(crate) use drafts::DraftSource;
pub(crate) use search::{CalendarAuthority, CalendarSource, StoredSearch};
pub(crate) use tasks::{TaskIdentity, is_task_mutation, is_task_tool};

use crate::{
    grant_snapshot::{DraftGrant, GrantStore, InboxSnapshot},
    inbox_grants::{InboxGrants, SearchField},
    inbox_reference::InboxScope,
    session_ledger::{
        CalendarChoice, HolderChoices, InboxConsent, Membership, NotificationChoices, SearchChoice,
        SessionLedger,
        calendar_consent::{CalendarConsent, HolderBinding},
        hash_fields,
    },
    session_reader::{InboxProvider, SessionGrant, SessionIdentity, SessionReader, SessionStore},
};

/// All inputs must belong to the same trusted configuration. The keys are
/// the derived INBOX reference and mail consent keys, not the master key.
pub struct StoredInbox<'a> {
    pub grants: &'a GrantStore,
    pub sessions: &'a SessionLedger,
    pub scope: InboxScope<'a>,
    pub reference_key: &'a [u8; 32],
    pub mail_key: &'a [u8; 32],
}

/// Verified bundled token claims. Times are whole Unix seconds. Use the
/// later of issuance and not-before for the inclusive start.
#[derive(Clone, Copy)]
pub struct VerifiedAccess<'a> {
    pub access_id: &'a str,
    pub starts: i64,
    pub expires: i64,
}

/// A comparison point for this request. It cannot authorize a read by itself.
pub struct StoredSession<'a> {
    request: Request<'a>,
    rolling: bool,
    completion: Option<ToolCompletion<'a>>,
    session_id: String,
    request_revision: String,
    authorization_revision: String,
    operator_revision: String,
    folders: Vec<FolderChoice>,
}

struct ToolCompletion<'a> {
    writer: &'a std::sync::Mutex<()>,
    take_success: &'a dyn Fn() -> Option<i64>,
}

impl ToolCompletion<'_> {
    // Enter before either grant or sign-in reads. A token exchange or refresh
    // cannot prune or rotate the family between its final authorization and
    // recording activity. The provider runs outside these local decisions.
    fn ordered<T>(&self, authorize: impl FnOnce() -> T, record: impl FnOnce(i64)) -> Option<T> {
        let _writer = self.writer.lock().ok()?;
        let result = authorize();
        // Inspect the response only after the read transactions have closed.
        if let Some(at) = (self.take_success)() {
            record(at);
        }
        Some(result)
    }
}

struct Decision<'a> {
    notifications: NotificationChoices,
    rolling: bool,
    grant: SessionGrant<'a>,
    authorization_revision: &'a str,
    operator_revision: &'a str,
    search_epoch: Option<&'a str>,
    folders: Vec<FolderChoice>,
    calendar: Option<CalendarChoice<'a>>,
    consent_calendar: Option<CalendarChoice<'a>>,
    drafts: Option<DraftGrant<'a>>,
    account_mail: Option<&'a crate::account_folders::AccountMailPermissions>,
    account_mailbox: Option<&'a str>,
    session_grant: &'a str,
    session_expires_at: i64,
    has_exchanged_consent: bool,
    is_mail_blocked: bool,
}

/// The credential family selected by the issuer. Never retry a failed
/// session lookup against the other family's permissions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Principal {
    Holder,
    Account,
}

#[derive(Clone, Copy)]
enum RequestAuthority<'a> {
    Bearer(VerifiedAccess<'a>),
    Notification(&'a notifications::Binding<'a>),
}

enum RequestRevision {
    Current(String),
    NotificationBindingMismatch,
}

struct Request<'a> {
    // Only message handles and paging cursors rotate with an app password.
    // The enrolled mailbox still identifies subscriptions and durable writes.
    mail_reference_id: Option<&'a str>,
    drafts: Option<&'a DraftSource<'a>>,
    principal: Principal,
    inbox: StoredInbox<'a>,
    authority: RequestAuthority<'a>,
    current_time: &'a dyn Fn() -> Option<i64>,
}

impl<'a> StoredInbox<'a> {
    /// Return the current Unix second only while provisioning still matches
    /// and the request is live. This check runs under storage locks. Never
    /// use the network or re-enter either store from it.
    pub fn bind(
        self,
        access: VerifiedAccess<'a>,
        current_time: &'a dyn Fn() -> Option<i64>,
    ) -> Option<StoredSession<'a>> {
        let principal = if self.sessions.is_server() {
            Principal::Account
        } else {
            Principal::Holder
        };
        self.bind_for(access, current_time, principal, None)
    }

    pub(crate) fn bind_for(
        self,
        access: VerifiedAccess<'a>,
        current_time: &'a dyn Fn() -> Option<i64>,
        principal: Principal,
        drafts: Option<&'a DraftSource<'a>>,
    ) -> Option<StoredSession<'a>> {
        self.bind_authority(
            RequestAuthority::Bearer(access),
            current_time,
            principal,
            drafts,
        )
    }

    fn bind_authority(
        self,
        authority: RequestAuthority<'a>,
        current_time: &'a dyn Fn() -> Option<i64>,
        principal: Principal,
        drafts: Option<&'a DraftSource<'a>>,
    ) -> Option<StoredSession<'a>> {
        if !self.scope.has_identifiers() {
            return None;
        }
        let request = Request {
            mail_reference_id: None,
            drafts,
            principal,
            inbox: self,
            authority,
            current_time,
        };
        let (
            session_id,
            request_revision,
            authorization_revision,
            operator_revision,
            folders,
            rolling,
        ) = request.inspect(|decision| {
            Some((
                decision.grant.identity.session_id.to_owned(),
                decision.grant.revision.to_owned(),
                decision.authorization_revision.to_owned(),
                decision.operator_revision.to_owned(),
                decision.folders,
                decision.rolling,
            ))
        })?;
        Some(StoredSession {
            request,
            rolling,
            completion: None,
            session_id,
            request_revision,
            authorization_revision,
            operator_revision,
            folders,
        })
    }
}

impl Request<'_> {
    fn now(&self) -> Option<i64> {
        let now = (self.current_time)()?;
        if now <= 0 {
            return None;
        }
        match self.authority {
            RequestAuthority::Bearer(access) if now < access.starts || now >= access.expires => {
                None
            }
            RequestAuthority::Bearer(_) | RequestAuthority::Notification(_) => Some(now),
        }
    }

    fn membership<'a>(&'a self, revision: &'a str) -> Membership<'a> {
        match self.authority {
            RequestAuthority::Bearer(access) => Membership::Access {
                id: access.access_id,
                revision,
            },
            RequestAuthority::Notification(binding) => {
                Membership::NotificationFamily(binding.session_id)
            }
        }
    }

    fn request_revision(&self, authorization: &str) -> Option<RequestRevision> {
        match self.authority {
            RequestAuthority::Bearer(access) => hash_fields(&[
                "ponsonby/stored-inbox-request/v2",
                access.access_id,
                authorization,
            ])
            .ok()
            .map(RequestRevision::Current),
            RequestAuthority::Notification(binding) => {
                Some(if binding.matches(self, authorization)? {
                    RequestRevision::Current(authorization.to_owned())
                } else {
                    RequestRevision::NotificationBindingMismatch
                })
            }
        }
    }

    fn mail_scope(&self) -> InboxScope<'_> {
        InboxScope {
            mailbox_id: self
                .mail_reference_id
                .unwrap_or(self.inbox.scope.mailbox_id),
            ..self.inbox.scope
        }
    }

    fn identity<'a>(&'a self, session_id: &'a str) -> SessionIdentity<'a> {
        SessionIdentity {
            session_id,
            inbox: self.mail_scope(),
        }
    }

    /// Keep the order used by the release callback. A writer
    /// to either store must wait for the final in-memory enqueue.
    fn inspect<T>(&self, apply: impl FnOnce(Decision<'_>) -> Option<T>) -> Option<T> {
        self.inspect_binding(apply, || None)
    }

    fn inspect_binding<T>(
        &self,
        apply: impl FnOnce(Decision<'_>) -> Option<T>,
        binding_mismatched: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        self.inbox
            .grants
            .with_current_record(|snapshot, drafts| {
                self.now()?;
                if self.principal == Principal::Account {
                    return self
                        .inbox
                        .sessions
                        .with_account_membership(
                            self.membership(snapshot.revision),
                            self.inbox.mail_key,
                            || self.now().unwrap_or_default(),
                            |account| {
                                if account.subject != self.inbox.scope.owner_id
                                    || account.subject != self.inbox.scope.mailbox_id
                                {
                                    return None;
                                }
                                let rights = &account.permissions;
                                if !rights.mail.is_valid() || !rights.calendar.is_valid() {
                                    return None;
                                }
                                let authorization = hash_fields(&[
                                    "ponsonby/account-permissions/v2",
                                    &account.subject,
                                    &account.session_id,
                                    snapshot.revision,
                                    &rights.revision().ok()?,
                                ])
                                .ok()?;
                                let revision = match self.request_revision(&authorization)? {
                                    RequestRevision::Current(revision) => revision,
                                    RequestRevision::NotificationBindingMismatch => {
                                        return binding_mismatched();
                                    }
                                };
                                let capabilities = self
                                    .inbox
                                    .sessions
                                    .account_capabilities(&snapshot.permissions);
                                let permissions = rights.inbox(&capabilities)?;
                                let folders = self
                                    .drafts
                                    .and_then(|source| {
                                        source.account_folder_choices(
                                            &account.mailbox,
                                            &account.draft_history,
                                            &rights.mail,
                                            &account.session_id,
                                            snapshot.revision,
                                        )
                                    })
                                    .unwrap_or_default();
                                let session_expires_at = match self.authority {
                                    RequestAuthority::Bearer(access) => {
                                        access.expires.min(account.session_expires_at)
                                    }
                                    RequestAuthority::Notification(_) => account.session_expires_at,
                                };
                                apply(Decision {
                                    authorization_revision: &authorization,
                                    operator_revision: snapshot.revision,
                                    search_epoch: permissions
                                        .can_search()
                                        .then_some(account.session_id.as_str()),
                                    folders,
                                    account_mail: Some(&rights.mail),
                                    account_mailbox: Some(&account.mailbox),
                                    calendar: rights.calendar.choice(),
                                    consent_calendar: rights.calendar.choice(),
                                    drafts: None,
                                    session_grant: &authorization,
                                    rolling: account.rolling,
                                    notifications: account.notifications,
                                    session_expires_at,
                                    has_exchanged_consent: true,
                                    is_mail_blocked: false,
                                    grant: SessionGrant {
                                        identity: self.identity(&account.session_id),
                                        revision: &revision,
                                        permissions,
                                        reference_key: self.inbox.reference_key,
                                    },
                                })
                            },
                        )
                        .ok()?
                        .flatten();
                }
                self.inbox
                    .sessions
                    .with_mail_consent(
                        self.membership(snapshot.revision),
                        snapshot.revision,
                        self.inbox.mail_key,
                        snapshot.permissions.can_change_read_state(),
                        // Zero makes the ledger refuse the handoff, including when
                        // the token expires while waiting for the second lock.
                        || self.now().unwrap_or_default(),
                        |session, consent, choices| {
                            let session_id = &session.id;
                            let (authorization_revision, permissions) =
                                self.decision(&snapshot, session_id, &consent, &choices)?;
                            // The operation remains tied to this bearer. Search handles
                            // can instead survive a refresh in the same authorized session.
                            let request_revision =
                                match self.request_revision(&authorization_revision)? {
                                    RequestRevision::Current(revision) => revision,
                                    RequestRevision::NotificationBindingMismatch => {
                                        return binding_mismatched();
                                    }
                                };
                            let search_epoch = match consent {
                                InboxConsent::Reviewed { epoch } => {
                                    permissions.can_search().then_some(epoch)
                                }
                                InboxConsent::Baseline | InboxConsent::Blocked { .. } => None,
                            };
                            apply(Decision {
                                authorization_revision: &authorization_revision,
                                folders: choices.folders,
                                account_mail: None,
                                account_mailbox: None,
                                search_epoch,
                                calendar: choices.calendar,
                                consent_calendar: choices.calendar,
                                drafts: match consent {
                                    InboxConsent::Blocked { .. } => None,
                                    InboxConsent::Baseline | InboxConsent::Reviewed { .. } => {
                                        drafts
                                    }
                                },
                                session_grant: &session.grant_hash,
                                rolling: session.rolling,
                                notifications: session.notifications,
                                session_expires_at: session.session_expires_at,
                                has_exchanged_consent: choices.is_exchanged,
                                is_mail_blocked: matches!(consent, InboxConsent::Blocked { .. }),
                                operator_revision: snapshot.revision,
                                grant: SessionGrant {
                                    identity: self.identity(session_id),
                                    revision: &request_revision,
                                    permissions,
                                    reference_key: self.inbox.reference_key,
                                },
                            })
                        },
                    )
                    .ok()?
                    .flatten()
            })
            .ok()?
    }

    fn decision(
        &self,
        snapshot: &InboxSnapshot<'_>,
        session_id: &str,
        consent: &InboxConsent<'_>,
        choices: &HolderChoices<'_>,
    ) -> Option<(String, InboxGrants)> {
        // Preserve a change of epoch even if the new decision would
        // independently permit the same read.
        let (kind, epoch, allowed) = match consent {
            InboxConsent::Baseline => ("baseline", "", true),
            InboxConsent::Blocked { epoch } => ("blocked", *epoch, false),
            InboxConsent::Reviewed { epoch } => ("reviewed", *epoch, true),
        };
        let offered = crate::inbox_grants::InboxReads::offered(&snapshot.permissions);
        let reads = choices.inbox.unwrap_or(offered).intersect(offered);
        let body = allowed && reads.body;
        let listing = (allowed && reads.list).then(|| snapshot.permissions.masks().0);
        let ceiling = if listing.is_some() && self.inbox.scope.has_search_identity() {
            let fields = snapshot.permissions.masks().1;
            if body {
                fields
            } else {
                fields & !(SearchField::Body as u64)
            }
        } else {
            0
        };
        let search = match (consent, choices.search) {
            (InboxConsent::Reviewed { .. }, SearchChoice::Full) => ceiling,
            (InboxConsent::Reviewed { .. }, SearchChoice::Fields) => {
                ceiling & !(SearchField::Body as u64)
            }
            (_, SearchChoice::Off) | (InboxConsent::Baseline | InboxConsent::Blocked { .. }, _) => {
                0
            }
        };
        let read_state = matches!(consent, InboxConsent::Reviewed { .. })
            && choices.read_state
            && reads.list
            && snapshot.permissions.can_change_read_state();
        let permissions =
            InboxGrants::decode(body, listing, Some(search), Some(read_state)).ok()?;
        let appointments = choices
            .calendar
            .filter(|choice| choice.availability || choice.details);
        let authorization_revision = hash_fields(&[
            "ponsonby/session-authorization/v1",
            session_id,
            snapshot.revision,
            kind,
            epoch,
            &search.to_string(),
            if read_state { "mark" } else { "no-mark" },
            appointments.map_or("", |c| c.enrollment),
            appointments.map_or("", |c| c.collection),
            if appointments.is_some_and(|c| c.availability) {
                "availability"
            } else {
                "no-availability"
            },
            if appointments.is_some_and(|c| c.details) {
                "details"
            } else {
                "no-details"
            },
            if appointments.is_some_and(|c| c.delete) {
                "delete"
            } else if appointments.is_some_and(|c| c.write) {
                "write"
            } else {
                "read"
            },
            if appointments.is_some_and(|c| c.location) {
                "location"
            } else {
                "no-location"
            },
        ])
        .ok()?;
        let authorization_revision = if appointments.is_some_and(|choice| !choice.combined) {
            hash_fields(&[&authorization_revision, "event-only"]).ok()?
        } else {
            authorization_revision
        };
        let authorization_revision = if reads == offered {
            authorization_revision
        } else {
            hash_fields(&[
                &authorization_revision,
                if reads.list { "list" } else { "no-list" },
                if reads.body { "body" } else { "no-body" },
            ])
            .ok()?
        };
        Some((authorization_revision, permissions))
    }
}

impl<'a> StoredSession<'a> {
    pub(crate) fn with_mail_reference_id(mut self, id: Option<&'a str>) -> Self {
        self.request.mail_reference_id = id;
        self
    }

    pub(crate) fn event_identity(&self) -> (&str, &str) {
        (&self.session_id, &self.request_revision)
    }

    /// The caller may synchronously enqueue a local decision under the
    /// grant and session locks. Never wait for a socket under those locks.
    pub(crate) fn with_current_access<T>(&self, release: impl FnOnce() -> T) -> Option<T> {
        self.with_decision(|decision| decision.map(|_| release()))
    }

    pub(crate) fn track_tool_calls(
        mut self,
        writer: &'a std::sync::Mutex<()>,
        take_success: &'a dyn Fn() -> Option<i64>,
    ) -> Self {
        if self.rolling {
            self.completion = Some(ToolCompletion {
                writer,
                take_success,
            });
        }
        self
    }

    /// Called after the tool releases its read locks. A failed update leaves
    /// the old deadline intact. Never turn a completed mutation into a retry.
    fn record_tool_call(&self, completed_at: i64) {
        let request = &self.request;
        let RequestAuthority::Bearer(access) = request.authority else {
            return;
        };
        let inbox = &request.inbox;
        let _ = inbox.grants.with_current_record(|snapshot, _| {
            if !self.rolling || snapshot.revision != self.operator_revision {
                return Ok(());
            }
            let activity = crate::session_ledger::ToolActivity {
                session_id: &self.session_id,
                bearer_expires_at: access.expires,
                completed_at,
            };
            match request.principal {
                Principal::Holder => inbox
                    .sessions
                    .record_holder_call(activity, request.current_time),
                Principal::Account => inbox.sessions.record_account_call(
                    activity,
                    inbox.mail_key,
                    inbox.scope.owner_id,
                    request.current_time,
                ),
            }
        });
    }

    pub(crate) fn existing_calendar_target(&self) -> Option<(String, String)> {
        self.with_decision(|decision| {
            let choice = decision?.calendar.filter(|choice| !choice.combined)?;
            Some((choice.enrollment.to_owned(), choice.collection.to_owned()))
        })
    }

    pub(crate) fn calendar_consent(&self, binding: HolderBinding) -> Option<CalendarConsent> {
        self.with_decision(|decision| {
            let decision = decision?;
            let scope = &self.request.inbox.scope;
            let is_exact_holder = binding.holder == scope.owner_id
                && binding.connection == scope.connection_id
                && binding.mailbox == scope.mailbox_id;
            if !decision.has_exchanged_consent
                || !is_exact_holder
                || binding.policy_revision != decision.operator_revision
            {
                return None;
            }
            CalendarConsent::from_exchanged(
                binding,
                self.request.now()?,
                &self.session_id,
                decision.session_expires_at,
                decision.is_mail_blocked,
                decision.consent_calendar,
            )
        })
    }

    /// Supply the enrolled provider. Drop this binding after the request.
    pub fn reader<'s, P: InboxProvider>(&'s self, provider: &'s P) -> SessionReader<'s, Self, P> {
        SessionReader {
            identity: self.request.identity(&self.session_id),
            store: self,
            provider,
        }
    }
}

impl StoredSession<'_> {
    fn with_decision<T>(&self, check: impl FnOnce(Option<Decision<'_>>) -> T) -> T {
        // Both store callbacks are one-shot. Only take the caller's
        // callback after all fallible work, while both locks are held.
        let mut pending = Some(check);
        let mut authorize = || {
            self.request.inspect(|decision| {
                let grant = &decision.grant;
                let current = grant.identity.session_id == self.session_id
                    && grant.revision == self.request_revision;
                pending
                    .take()
                    .map(|check| check(current.then_some(decision)))
            })
        };
        let result = match &self.completion {
            Some(completion) => completion
                .ordered(authorize, |at| self.record_tool_call(at))
                .flatten(),
            None => authorize(),
        };
        match pending {
            Some(deny) => deny(None),
            None => result.expect("a completed handoff always returns its result"),
        }
    }
}

impl SessionStore for StoredSession<'_> {
    fn with_current<T>(
        &self,
        session_id: &str,
        check: impl FnOnce(Option<SessionGrant<'_>>) -> T,
    ) -> T {
        if session_id != self.session_id {
            return check(None);
        }
        // The single-message reader only needs permission to open a body.
        self.with_decision(|decision| {
            check(decision.and_then(|decision| {
                let mut grant = decision.grant;
                grant.permissions =
                    InboxGrants::decode(grant.permissions.can_open_body(), None, None, None)
                        .ok()?;
                Some(grant)
            }))
        })
    }
}
