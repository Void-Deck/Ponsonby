// SPDX-License-Identifier: AGPL-3.0-only

//! One verified Mailcow login per browser review. The browser cannot choose
//! an address or a server. Only the proof can select the pending account.

mod calendar;
mod folders;
mod owner_mail;

use owner_mail::DraftCreationChoice;

use super::{
    BrowserProof, BrowserStep, ConsentPost, Endpoint,
    Failure::{self, *},
    Registration, Reply, Role, Sender, matching_cookie, redirect, reply_open, set_cookie,
};
use crate::{
    authorization::{browser::is_canonical_32_byte_base64url, form_fields, owner_consent_fields},
    inbox_grants::InboxGrants,
    session_ledger::{
        ConnectionChoices, NotificationChoices, SearchChoice,
        accounts::{
            AccountApproval, AccountReview, AccountReviewCheck, Permissions, PreparedReview,
        },
        calendar_consent::CalendarPermissions,
    },
};
use std::time::{Duration, Instant};

impl Endpoint {
    /// The two forms share state and denial fields. Select the handler
    /// from the server's pending proof, never from submitted permissions.
    pub(super) fn uses_account_review(
        &self,
        reg: &Registration,
        post: &ConsentPost<'_>,
    ) -> Result<bool, Failure> {
        if self.sessions.mailbox_owners() {
            return Ok(true);
        }
        if !self.sessions.is_migrated() {
            return Ok(self.sessions.is_server());
        }
        let [media_type] = post.content_types else {
            return Err(Invalid);
        };
        if post.origins != [self.config.issuer.as_str()] {
            return Err(Invalid);
        }
        let fields = form_fields(media_type, post.body).ok_or(Invalid)?;
        let state = fields
            .get("state")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or(Invalid)?;
        let proof = BrowserProof {
            state,
            token: matching_cookie(state, post.cookies).ok_or(Invalid)?,
        };
        if !proof.accepts_csrf(fields.get("csrf").ok_or(Invalid)?) {
            return Err(Invalid);
        }
        let issuer = self.issuer();
        self.grants
            .with_current_record(|snapshot, drafts| {
                reg.connection(self, reg.client(&issuer), &snapshot, drafts)
                    .is_account_review(&proof)
                    .map_err(|_| Unavailable)
            })
            .map_err(|_| Unavailable)?
    }

    pub(super) fn account_consent(
        &self,
        reg: &Registration,
        post: ConsentPost<'_>,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        let [media_type] = post.content_types else {
            return Err(Invalid);
        };
        if post.origins != [self.config.issuer.as_str()] {
            return Err(Invalid);
        }
        let mut fields = if self.sessions.mailbox_owners() {
            owner_consent_fields(media_type, post.body)
        } else {
            form_fields(media_type, post.body)
        }
        .ok_or(Invalid)?;
        let state = fields
            .remove("state")
            .filter(|s| is_canonical_32_byte_base64url(s))
            .ok_or(Invalid)?;
        let proof = BrowserProof {
            state: &state,
            token: matching_cookie(&state, post.cookies).ok_or(Invalid)?,
        };
        if !proof.accepts_csrf(&fields.remove("csrf").ok_or(Invalid)?) {
            return Err(Invalid);
        }
        let decision = fields.remove("decision").ok_or(Invalid)?;
        if decision == "deny" {
            return self.finish_account(reg, &proof, None, send);
        }
        if !matches!(
            decision.as_ref(),
            "checkAccess" | "createCalendar" | "allow"
        ) {
            return Err(Invalid);
        }
        let issuer = self.issuer();
        let inspect = || {
            self.grants
                .with_current_record(|snapshot, drafts| {
                    let connection = reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                    let checked = connection
                        .inspect_account_review(&proof)
                        .map_err(|_| Unavailable)?
                        .ok_or(Invalid)?;
                    Ok::<_, Failure>((checked, connection.grants))
                })
                .map_err(|_| Unavailable)?
        };
        let (review, grants) = inspect()?;
        let prepared = review.prepared.as_ref();
        let entered = crate::authorization::consent::submitted_password(
            &mut fields,
            review.password.is_some(),
        )
        .ok_or(Invalid)?;
        if entered.is_some() && prepared.is_some() {
            return Err(Invalid);
        }
        let password = entered.as_deref().or_else(|| prepared?.password.as_deref());
        let calendar = calendar::request(&mut fields, decision == "checkAccess")?;
        if fields.contains_key(owner_mail::SEND_SUBMIT_FIELD)
            && !(self.sessions.mailbox_owners() && self.sending_enabled())
            || fields.contains_key(owner_mail::SEND_FILE_SENT_FIELD) && !self.sent_filing_enabled()
        {
            return Err(Invalid);
        }
        let offer = prepared.and_then(|p| p.mail.as_ref());
        let (mail, draft_creation) = match offer {
            Some(offer) if offer.owner_choices => {
                match owner_mail::select(offer, &mut fields, decision == "allow") {
                    Ok(choices) => choices,
                    Err(message) => return super::page::account_error(message),
                }
            }
            Some(offer) => {
                let (mail, creation) = folders::select(offer, &mut fields).ok_or(Invalid)?;
                (mail, creation.map(DraftCreationChoice::draft_access))
            }
            None => Default::default(),
        };
        let search = match fields.remove("mail-INBOX").as_deref() {
            None | Some("off") => SearchChoice::Off,
            Some("search") => SearchChoice::Fields,
            Some("full") => SearchChoice::Full,
            _ => return Err(Invalid),
        };
        let mut checked = |name: &str| match fields.remove(name).as_deref() {
            Some("on") => Ok(true),
            None => Ok(false),
            _ => Err(Invalid),
        };
        let renew = checked("renew")?;
        let mut rights = Permissions {
            list: checked("listing")?,
            body: checked("body")?,
            preview: self
                .sessions
                .mailbox_owners()
                .then(|| checked("inboxPreview"))
                .transpose()?,
            read_state: checked("inboxReadState")?,
            search,
            mail,
            calendar: Default::default(),
        };
        let notifications =
            crate::authorization::consent::notification_choices(&mut fields).ok_or(Invalid)?;
        let reads = crate::inbox_grants::InboxReads {
            list: rights.list,
            body: rights.body,
        };
        if let Some(reason) =
            super::page::inbox_correction(reads, search_mode(rights.search), rights.read_state)
        {
            return super::page::account_error(reason);
        }
        if rights.preview == Some(true) && !rights.list {
            return super::page::account_error("To include previews, select List inbox messages.");
        }
        if !fields.is_empty() || rights.inbox(&grants).is_none() {
            return Err(Invalid);
        }
        let creation = calendar.creation.as_ref();
        if calendar.selection.as_ref().is_some_and(|choice| {
            !prepared.is_some_and(|p| p.calendars.iter().any(|id| id == choice.id()))
        }) || creation.is_some() && creation != prepared.and_then(|p| p.creation.as_ref())
            || decision == "createCalendar" && (creation.is_none() || calendar.selection.is_some())
            || decision == "checkAccess" && !Options::initial(self).can_check
        {
            return Err(Invalid);
        }
        if decision == "allow"
            && rights.is_empty()
            && calendar.selection.is_none()
            && draft_creation.is_none()
        {
            return super::page::account_error("Choose at least one permission.");
        }

        // No storage lock spans a provider call. Every observation belongs
        // to the exact signed-in mailbox and the same pending browser proof.
        let current = || {
            reply_open(send)
                && inspect().is_ok_and(|(live, _)| live.review_hash == review.review_hash)
        };
        let mut imap = self.provider(None);
        imap.username = &review.mailbox;
        imap.password = password.or(review.password.as_deref()).ok_or(Invalid)?;
        if !reply_open(send) {
            return Err(Unavailable);
        }
        match imap.check_login() {
            Ok(()) => {}
            Err(crate::imap::LoginFailure::Unavailable) => return super::page::login_unavailable(),
            Err(crate::imap::LoginFailure::Rejected) => {
                let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
                if !reply_open(send) {
                    return Err(Unavailable);
                }
                return self
                    .grants
                    .with_current_record(|snapshot, drafts| {
                        let connection =
                            reg.connection(self, reg.client(&issuer), &snapshot, drafts);
                        let retry = connection
                            .retry_account_review(&proof, &review)
                            .map_err(|_| Unavailable)?
                            .ok_or(Invalid)?;
                        let mut options = Options::suggested(self, &retry, &connection.grants);
                        options.rejected_password = true;
                        super::page::account(
                            &self.config,
                            &connection.grants,
                            &state,
                            retry,
                            &review.mailbox,
                            review.offline,
                            options,
                        )
                    })
                    .map_err(|_| Unavailable)?;
            }
        }
        let setup = self
            .account_calendar_setup
            .as_ref()
            .filter(|s| s.is_enabled());
        let key = &self.config.reference_key;
        let drafts = self.drafts();
        if decision != "allow" {
            if decision == "createCalendar" {
                setup
                    .ok_or(Invalid)?
                    .create(
                        key,
                        imap.username,
                        imap.password,
                        creation.ok_or(Invalid)?,
                        &current,
                    )
                    .ok_or(Unavailable)?;
            }
            let mail = folders::discover(
                drafts.as_ref(),
                &imap,
                &review.draft_history,
                deadline()?,
                current,
                self.sessions.mailbox_owners() && self.sending_enabled(),
                self.sent_filing_enabled(),
            );
            let calendars =
                setup.map(|setup| setup.review(key, imap.username, imap.password, &current));
            let next = PreparedReview {
                password: password.map(str::to_owned),
                mail,
                calendars: calendars
                    .iter()
                    .flat_map(|review| &review.calendars)
                    .map(|c| c.id.clone())
                    .collect(),
                creation: calendars
                    .as_ref()
                    .and_then(|review| review.creation.clone()),
            };
            let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
            if !reply_open(send) {
                return Err(Unavailable);
            }
            return self
                .grants
                .with_current_record(|snapshot, draft_grant| {
                    let connection =
                        reg.connection(self, reg.client(&issuer), &snapshot, draft_grant);
                    let updated = connection
                        .prepare_account_review(&proof, &review, &next, notifications)
                        .map_err(|_| Unavailable)?
                        .ok_or(Invalid)?;
                    let suggestions = updated
                        .suggestions
                        .as_ref()
                        .filter(|_| decision == "checkAccess");
                    let mut extra = String::new();
                    if let Some(mail) = &next.mail {
                        let saved = suggestions
                            .and_then(|choices| choices.mail.as_ref())
                            .filter(|_| {
                                drafts
                                    .as_ref()
                                    .and_then(|drafts| drafts.settings.account_policy())
                                    .is_some_and(|(_, revision)| revision == mail.policy)
                            });
                        extra = if mail.owner_choices {
                            owner_mail::render(mail, saved)
                        } else {
                            folders::render(mail, saved)
                        };
                    } else {
                        extra.push_str(folders::UNAVAILABLE);
                    }
                    let saved_calendar = suggestions
                        .and_then(|choices| choices.calendar.as_ref())
                        .filter(|_| setup.is_some_and(|setup| setup.is_enabled()));
                    let mut selected_calendar_permissions = CalendarPermissions::default();
                    if let Some(calendars) = &calendars {
                        let (controls, selected) = calendar::controls(calendars, saved_calendar);
                        extra.push_str(&controls);
                        selected_calendar_permissions = selected;
                    }
                    let calendar_details = calendars.as_ref().is_some_and(|review| {
                        review
                            .calendars
                            .iter()
                            .any(|calendar| calendar.ceiling.details)
                    });
                    let task_read = calendars.as_ref().is_some_and(|review| {
                        review
                            .calendars
                            .iter()
                            .any(|calendar| calendar.ceiling.task_read)
                    });
                    let mut options =
                        Options::prepared(&rights, extra, calendar_details, task_read);
                    options.replacing_password = password.is_some() && review.password.is_some();
                    options.selected_calendar_permissions = selected_calendar_permissions;
                    if password.is_none() || review.password.is_none() {
                        let saved = self.suggested_connection(&updated, &connection.grants);
                        options.connection = ConnectionChoices {
                            reviewed_tools: saved.reviewed_tools,
                            renew,
                            notifications: reviewed_notifications(
                                updated.reviewed_alerts,
                                saved.notifications,
                            ),
                        };
                    }
                    super::page::account(
                        &self.config,
                        &connection.grants,
                        &state,
                        updated,
                        &review.mailbox,
                        review.offline,
                        options,
                    )
                })
                .map_err(|_| Unavailable)?;
        }

        if let Some(selection) = &calendar.selection {
            rights.calendar = setup
                .ok_or(Invalid)?
                .approve(key, imap.username, imap.password, selection, &current)
                .ok_or(Invalid)?;
        }
        if !rights.mail.is_empty()
            && !folders::verify_selection(
                drafts.as_ref().ok_or(Invalid)?,
                &imap,
                offer.ok_or(Invalid)?,
                &rights.mail,
                deadline()?,
                current,
            )
        {
            return Err(Invalid);
        }
        let sent = rights.mail.sent_destination().or_else(|| {
            draft_creation
                .as_ref()
                .and_then(DraftCreationChoice::sent_destination)
        });
        if let Some(sent) = sent
            && (!self.sent_filing_enabled()
                || !imap
                    .discover_sent_folder(deadline()?, current)
                    .is_ok_and(|live| &live == sent))
        {
            return super::page::account_error(
                "Ponsonby could not verify the same private Sent folder. Check folders again or clear Save a copy in Sent.",
            );
        }
        let mut approval = AccountApproval {
            renew,
            notifications,
            password,
            permissions: rights,
            calendar_offer: calendar.selection.as_ref().map(|choice| choice.id()),
        };
        if let Some(creation) = draft_creation {
            let requested = creation.access();
            let offer = offer.ok_or(Invalid)?;
            let source = drafts.as_ref().ok_or(Invalid)?;
            let claim = || {
                if !reply_open(send)
                    || (!approval.permissions.calendar.is_empty()
                        && !setup.is_some_and(|s| s.installation_current()))
                {
                    return None;
                }
                source.validate_account_mail(
                    &review.mailbox,
                    &review.draft_history,
                    offer,
                    &approval.permissions.mail,
                )?;
                source.settings.claim_draft_creation(
                    &review.mailbox,
                    &review.review_hash,
                    &offer.policy,
                    requested,
                )
            };
            let reserve = || {
                let _writer = self.issuer_writer.lock().ok()?;
                self.grants
                    .with_current_record(|snapshot, grant| {
                        let connection =
                            reg.connection(self, reg.client(&issuer), &snapshot, grant);
                        connection
                            .claim_account_draft_creation(
                                &proof, &review, &approval, requested, claim,
                            )
                            .ok()
                            .flatten()
                    })
                    .ok()
                    .flatten()
            };
            let Some(choice) = folders::create(
                source,
                &imap,
                offer,
                requested,
                deadline()?,
                current,
                reserve,
            ) else {
                return super::page::account_error(
                    "Ponsonby could not verify the new drafts folder. Check your folders in Mailcow and sign in again. You can connect without drafts.",
                );
            };
            approval.permissions.mail.draft = Some(choice);
            if let Err(message) = creation.apply(&mut approval.permissions.mail) {
                return super::page::account_error(message);
            }
        }
        self.finish_account(reg, &proof, Some((&review, approval)), send)
    }

    fn suggested_connection(
        &self,
        review: &AccountReview,
        grants: &InboxGrants,
    ) -> ConnectionChoices {
        review
            .suggestions
            .as_ref()
            .filter(|saved| saved.inbox(grants).is_some())
            .filter(|saved| {
                saved.mail.as_ref().is_none_or(|mail| {
                    self.drafts()
                        .and_then(|drafts| drafts.settings.account_policy())
                        .is_some_and(|(_, revision)| revision == mail.policy)
                })
            })
            .map(|saved| saved.connection())
            .unwrap_or_default()
    }

    fn finish_account(
        &self,
        reg: &Registration,
        proof: &BrowserProof<'_>,
        approval: Option<(&AccountReviewCheck, AccountApproval<'_>)>,
        send: &Sender<Reply>,
    ) -> Result<Reply, Failure> {
        let issuer = self.issuer();
        let _writer = self.issuer_writer.lock().map_err(|_| Unavailable)?;
        if approval.is_some() && !reply_open(send) {
            return Err(Unavailable);
        }
        let result = self
            .grants
            .with_current_record(|snapshot, drafts| {
                if let Some((review, selected)) = &approval {
                    if !selected.permissions.mail.is_empty() {
                        let offer = review
                            .prepared
                            .as_ref()
                            .and_then(|p| p.mail.as_ref())
                            .ok_or(Invalid)?;
                        let mail = &selected.permissions.mail;
                        if !offer.permits_submission(mail)
                            || (mail.approved_submission() && !self.sending_enabled())
                            || (mail.sent_destination().is_some() && !self.sent_filing_enabled())
                        {
                            return Err(Invalid);
                        }
                        self.drafts()
                            .ok_or(Invalid)?
                            .validate_account_mail(
                                &review.mailbox,
                                &review.draft_history,
                                offer,
                                mail,
                            )
                            .ok_or(Invalid)?;
                    }
                    if !selected.permissions.calendar.is_empty()
                        && !self
                            .account_calendar_setup
                            .as_ref()
                            .is_some_and(|s| s.installation_current())
                    {
                        return Err(Invalid);
                    }
                }
                reg.connection(self, reg.client(&issuer), &snapshot, drafts)
                    .decide_account(proof, approval, |mailbox, choice| {
                        self.drafts()?
                            .settings
                            .prepare_account_enrollment(mailbox, choice)
                    })
                    .map_err(|_| Unavailable)?
                    .ok_or(Invalid)
            })
            .map_err(|_| Unavailable)??;
        let (field, value) = result
            .code
            .as_deref()
            .map_or(("error", "access_denied"), |code| ("code", code));
        let url = reg
            .client(&issuer)
            .response(field, value, result.state.as_deref());
        let step = BrowserStep::decision(Role::Account, result.code.is_some());
        redirect(&url, Some(&set_cookie(proof.state, "", 0))).map(|reply| step.mark(reply))
    }
}

fn deadline() -> Result<Instant, Failure> {
    crate::request_budget::before(Instant::now() + Duration::from_secs(15)).ok_or(Unavailable)
}

#[derive(Default)]
pub(super) struct Options {
    pub(super) can_check: bool,
    pub(super) prepared: bool,
    pub(super) replacing_password: bool,
    pub(super) rejected_password: bool,
    pub(super) extra: String,
    pub(super) connection: ConnectionChoices,
    pub(super) selected_calendar_permissions: CalendarPermissions,
    pub(super) calendar_details: bool,
    pub(super) task_read: bool,
    pub(super) list: bool,
    pub(super) preview: Option<bool>,
    pub(super) body: bool,
    pub(super) read_state: bool,
    pub(super) search: &'static str,
}

impl Options {
    pub(super) fn initial(endpoint: &Endpoint) -> Self {
        let can_check = endpoint
            .drafts()
            .is_some_and(|d| d.can_offer_account_mail())
            || endpoint
                .account_calendar_setup
                .as_ref()
                .is_some_and(|s| s.is_enabled());
        Self {
            can_check,
            preview: endpoint.sessions.mailbox_owners().then_some(false),
            extra: if can_check {
                String::new()
            } else {
                folders::UNAVAILABLE.to_owned()
            },
            search: "off",
            ..Default::default()
        }
    }

    pub(super) fn suggested(
        endpoint: &Endpoint,
        review: &AccountReview,
        grants: &InboxGrants,
    ) -> Self {
        let mut options = Self::initial(endpoint);
        let Some(saved) = &review.suggestions else {
            return options;
        };
        if let Some(inbox) = saved.inbox(grants) {
            options.connection = endpoint.suggested_connection(review, grants);
            options.list = inbox.list;
            if options.preview.is_some() {
                options.preview = Some(inbox.preview.unwrap_or(false));
            }
            options.body = inbox.body;
            options.read_state = inbox.read_state;
            options.search = search_mode(inbox.search);
        }
        options
    }

    fn prepared(
        permissions: &Permissions,
        extra: String,
        calendar_details: bool,
        task_read: bool,
    ) -> Self {
        Self {
            can_check: true,
            prepared: true,
            extra,
            calendar_details,
            task_read,
            list: permissions.list,
            preview: permissions.preview,
            body: permissions.body,
            read_state: permissions.read_state,
            search: search_mode(permissions.search),
            ..Default::default()
        }
    }
}

// Inbox is on the initial form. Suggestions for a discovered calendar
// must still be permitted by the current policy and saved consent.
fn reviewed_notifications(
    reviewed: NotificationChoices,
    saved: NotificationChoices,
) -> NotificationChoices {
    NotificationChoices::from_checks(
        reviewed.inbox(),
        saved.reminders() && reviewed.reminders(),
        saved.tasks() && reviewed.tasks(),
        saved.appointment_changes() && reviewed.appointment_changes(),
    )
}

fn search_mode(choice: SearchChoice) -> &'static str {
    match choice {
        SearchChoice::Off => "off",
        SearchChoice::Fields => "search",
        SearchChoice::Full => "full",
    }
}
