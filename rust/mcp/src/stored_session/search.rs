// SPDX-License-Identifier: AGPL-3.0-only

//! Bind discovery and each universal search to the same exchanged decision.

use super::{Decision, DraftSource, StoredSession, TaskIdentity, tasks::TaskRights};
use crate::{
    caldav::{CalDavAccount, DiscoveryPolicy},
    calendar_claim::{
        CalendarClaim, CalendarObservationGuard, CalendarOperation,
        attempts::{Attempts, CalendarAttemptIdentity},
        setup::ExistingAuthority,
    },
    discovery::{InventoryAccess, NotificationTools, ToolSet},
    imap::{ImapAccount, SearchPage},
    inbox_grants::InboxGrants,
    universal_search::{
        self, Appointment, CalendarGrant, CalendarRequest, Folder, Grants, MailGrant, SearchAccess,
        TextRequest,
    },
};
use std::time::Instant;

/// One exact calendar from the immutable operator enrollment.
/// Its presence cannot substitute for a holder decision.
pub(crate) struct CalendarSource<'a> {
    pub account: CalDavAccount<'a>,
    pub authority: CalendarAuthority<'a>,
    pub policy: DiscoveryPolicy<'a>,
    pub enrollment: &'a str,
    pub collection: &'a str,
    pub zone: &'a str,
    pub availability: bool,
    pub details: bool,
    pub location: bool,
    pub write: bool,
    pub tasks: Option<&'a TaskIdentity>,
    pub legacy_write_identity: Option<CalendarAttemptIdentity<'a>>,
}

pub(crate) enum CalendarAuthority<'a> {
    Combined(&'a CalendarClaim),
    Existing {
        access: ExistingAuthority<'a>,
        claim: Option<&'a CalendarClaim>,
    },
}

pub(super) enum CalendarObservation<'a> {
    Anchored(CalendarObservationGuard<'a>),
    Unclaimed,
}

impl CalendarObservation<'_> {
    pub(super) fn retire(&self) {
        if let Self::Anchored(read) = self {
            read.retire();
        }
    }
}

impl CalendarSource<'_> {
    fn claim(&self) -> Option<&CalendarClaim> {
        match self.authority {
            CalendarAuthority::Combined(claim) => Some(claim),
            CalendarAuthority::Existing { claim, .. } => claim,
        }
    }

    pub(super) fn with_current<T>(&self, apply: impl FnOnce(bool) -> T) -> T {
        if let Some(claim) = self.claim() {
            return claim.with_current(apply);
        }
        let CalendarAuthority::Existing { access, .. } = self.authority else {
            return apply(false);
        };
        apply(access.is_current())
    }

    pub(super) fn begin_read(&self) -> Option<CalendarObservation<'_>> {
        if let Some(claim) = self.claim() {
            return claim.begin_read().map(CalendarObservation::Anchored);
        }
        self.with_current(|active| active.then_some(CalendarObservation::Unclaimed))
    }

    pub(super) async fn wait_for_observation(
        &self,
        operation: CalendarOperation,
        current: impl Fn() -> bool,
    ) -> Option<CalendarObservation<'_>> {
        if let Some(claim) = self.claim() {
            return claim
                .wait_for_observation(operation, current)
                .await
                .map(CalendarObservation::Anchored);
        }
        self.begin_read()
    }

    pub(super) fn policy_is_current(&self) -> bool {
        match self.authority {
            CalendarAuthority::Combined(_) => true,
            CalendarAuthority::Existing { access, .. } => access.policy.is_current(),
        }
    }

    pub(super) fn lock_attempts<'a>(
        &'a self,
        policy_current: &'a dyn Fn() -> bool,
    ) -> Option<Attempts<'a>> {
        if let Some(claim) = self.claim() {
            return claim.lock_attempts();
        }
        let CalendarAuthority::Existing { access, .. } = self.authority else {
            return None;
        };
        Attempts::open_existing(access.store?, policy_current)
    }

    pub(super) fn store_id(&self) -> Option<&str> {
        match self.authority {
            CalendarAuthority::Combined(claim) => Some(claim.store_id()),
            CalendarAuthority::Existing { access, .. } => Some(access.store?.store_id()),
        }
    }

    pub(super) fn task_binding(&self) -> Option<(&TaskIdentity, &CalendarClaim)> {
        let CalendarAuthority::Combined(claim) = self.authority else {
            return None;
        };
        Some((self.tasks?, claim))
    }

    pub(super) fn matches(&self, choice: crate::session_ledger::CalendarChoice<'_>) -> bool {
        self.enrollment == choice.enrollment
            && self.collection == choice.collection
            && matches!(self.authority, CalendarAuthority::Combined(_)) == choice.combined
    }
}

pub(crate) struct StoredSearch<'a> {
    pub session: &'a StoredSession<'a>,
    pub imap: &'a ImapAccount<'a>,
    pub calendar: Option<CalendarSource<'a>>,
    pub drafts: Option<&'a DraftSource<'a>>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct EventRights {
    pub available: bool,
    pub write: bool,
    pub delete: bool,
    pub(super) tasks: Option<TaskRights>,
}
impl StoredSearch<'_> {
    /// Lock order is grant, sign-in, then the calendar creation claim.
    /// Only the final in-memory handoff runs inside those transactions.
    pub(super) fn with_access<'a, T>(
        &'a self,
        provide: impl FnOnce(Option<Grants<'a>>, EventRights, Option<&Decision<'_>>) -> T,
    ) -> T {
        self.session.with_decision(|latest| {
            let Some(decision) = latest else {
                return provide(None, EventRights::default(), None);
            };
            // Keep the INBOX decision even if it carries zero search
            // permissions. Discovery needs its independent mail grants.
            let mut grants = Grants {
                scope: self.session.request.mail_scope(),
                revision: &self.session.authorization_revision,
                mail: vec![MailGrant {
                    folder: Folder::Inbox,
                    permissions: decision.grant.permissions.clone(),
                }],
                calendar: None,
            };
            let Some((source, choice)) = self
                .calendar
                .as_ref()
                .zip(decision.calendar)
                .filter(|(source, choice)| source.matches(*choice))
            else {
                return provide(Some(grants), EventRights::default(), Some(&decision));
            };
            source.with_current(|active| {
                if active && source.details && choice.details {
                    grants.calendar = Some(CalendarGrant {
                        collection: source.collection,
                        zone: source.zone,
                        location: source.location && choice.location,
                    });
                }
                // The claim read can block. Recheck the clock and cancellation.
                let write = grants.calendar.is_some() && source.write && choice.write;
                provide(
                    self.session.request.now().map(|_| grants),
                    EventRights {
                        available: active && source.availability && choice.availability,
                        write,
                        delete: write && choice.delete,
                        tasks: source
                            .tasks
                            .filter(|_| active)
                            .and_then(|task| task.rights(choice)),
                    },
                    Some(&decision),
                )
            })
        })
    }
}

impl StoredSearch<'_> {
    // Appointment-only calls do not need to open the draft selection store.
    fn with_inventory<'a, T>(
        &'a self,
        provide: impl FnOnce(Option<Grants<'a>>, EventRights, Option<&Decision<'_>>) -> T,
    ) -> T {
        self.with_access(|grants, events, decision| {
            let Some((mut grants, decision)) = grants.zip(decision) else {
                return provide(None, EventRights::default(), None);
            };
            self.with_folders(decision, |choices| {
                grants
                    .mail
                    .extend(choices.into_iter().map(|choice| MailGrant {
                        folder: choice.folder(),
                        permissions: choice.permissions.clone(),
                    }));
                provide(
                    self.session.request.now().map(|_| grants),
                    events,
                    Some(decision),
                )
            })
        })
    }

    fn with_search_access<'a, T>(&'a self, provide: impl FnOnce(Option<Grants<'a>>) -> T) -> T {
        self.with_inventory(|mut grants, _, _| {
            // Search cursors bind the authorized traversal. Additional list
            // and open rights must not change that traversal or its identity.
            if let Some(current) = &mut grants {
                current.mail.retain(|grant| {
                    grant.folder == Folder::Inbox
                        || universal_search::searchable(&grant.permissions)
                });
            }
            provide(grants)
        })
    }
}

impl InventoryAccess for StoredSearch<'_> {
    const SERVES_APPS: bool = true;

    fn release_inventory(
        &self,
        notifications: NotificationTools,
        enqueue: impl FnOnce(Option<ToolSet<'_>>),
    ) {
        self.release_inventory_with(
            notifications,
            #[cfg(feature = "approval-rehearsal")]
            None,
            enqueue,
        );
    }
}

#[cfg(feature = "approval-rehearsal")]
type SendTool<'a> = &'a dyn Fn(&str, &str, &str) -> Option<serde_json::Value>;

impl StoredSearch<'_> {
    pub(crate) fn release_inventory_with(
        &self,
        notifications: NotificationTools,
        #[cfg(feature = "approval-rehearsal")] send_tool: Option<SendTool<'_>>,
        enqueue: impl FnOnce(Option<ToolSet<'_>>),
    ) {
        self.with_inventory(|current, events, decision| {
            let Some(grants) = current.as_ref() else {
                return enqueue(None);
            };
            let inbox = grants
                .mail
                .iter()
                .find(|grant| grant.folder == Folder::Inbox);
            let Some(inbox) = inbox else {
                return enqueue(None);
            };
            let show_status = notifications != NotificationTools::Disabled
                && decision.is_some_and(|decision| {
                    self.notification_access_for(grants, events, decision)
                        .is_some()
                });
            #[cfg(feature = "approval-rehearsal")]
            let send_tool = decision.zip(send_tool).and_then(|(decision, send_tool)| {
                self.with_current_send_identity(decision, send_tool)
            });
            let publish = |draft_tools| {
                if self.session.request.now().is_none() {
                    return enqueue(None);
                }
                enqueue(Some(ToolSet::StoredSession {
                    inbox: &inbox.permissions,
                    mail: &grants.mail,
                    additional: universal_search::tool(grants)
                        .into_iter()
                        .chain(super::appointments::tools(
                            events,
                            grants.calendar.is_some(),
                        ))
                        .chain(draft_tools)
                        .chain(
                            #[cfg(feature = "approval-rehearsal")]
                            send_tool,
                            #[cfg(not(feature = "approval-rehearsal"))]
                            None::<serde_json::Value>,
                        )
                        .chain(
                            (show_status && notifications == NotificationTools::StatusAndPairing)
                                .then(super::notifications::origin_tool),
                        )
                        .chain(show_status.then(super::notifications::status_tool))
                        .chain(events.tasks.into_iter().flat_map(|tasks| {
                            super::tasks::tools(tasks.categories).into_iter().chain(
                                super::tasks::mutation_tools(
                                    tasks.categories,
                                    tasks.write,
                                    tasks.delete,
                                ),
                            )
                        }))
                        .collect(),
                }));
            };
            if let Some((drafts, decision)) = self.drafts.zip(decision) {
                drafts.with_tools(self.session, decision, publish);
            } else {
                publish(Vec::new());
            }
        });
    }
}

impl SearchAccess for StoredSearch<'_> {
    fn current(&self) -> Option<Grants<'_>> {
        self.with_search_access(|grants| grants)
    }

    fn release(&self, enqueue: impl FnOnce(Option<Grants<'_>>)) {
        self.with_search_access(enqueue);
    }

    fn messages(
        &self,
        request: TextRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Option<SearchPage> {
        let start = Instant::now();
        let elapsed = || start.elapsed();
        match request.folder {
            Folder::Inbox => self
                .imap
                .search_text(request, grants, still_current, elapsed)
                .ok(),
            Folder::Private { .. } => {
                let choice = self.session.folders.iter().find(|saved| {
                    saved.folder() == request.folder && &saved.permissions == grants
                })?;
                self.imap
                    .search_private_text(
                        request,
                        choice.provider_id.as_deref(),
                        grants,
                        still_current,
                        elapsed,
                    )
                    .ok()
            }
        }
    }

    async fn appointments(
        &self,
        request: CalendarRequest<'_>,
        still_current: impl Fn() -> bool,
    ) -> Option<Vec<Appointment>> {
        self.appointment_report(request, None, still_current).await
    }
}
