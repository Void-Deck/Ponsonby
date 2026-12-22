// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded local search of authorized mail. The query never goes to IMAP.

use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use chrono::{Datelike, NaiveDate};

use super::{Identities, ListField, MessageUnavailable, SelectedMailbox, headers, valid_limit};
use crate::{
    imap::{
        ImapAccount,
        body::{BodyFailure, BodyReader},
        private_folder::PrivateFolder,
    },
    inbox_grants::{InboxGrants, SearchField},
    inbox_listing::{InboxRow, InboxUnavailable},
    mail_read::MessageKey,
    universal_search::Folder,
};

pub(super) const WINDOW: u32 = 50;
pub(super) const BODY_SCAN_BUDGET: Duration = Duration::from_secs(6);

enum MatchSource {
    Displayed(ListField),
    Body,
}

/// The caller trims the query and authenticates the cursor against this
/// exact search, session, grant revision and folder before calling the adapter.
pub struct SearchRequest<'a> {
    pub field: SearchField,
    pub query: &'a str,
    pub since: Option<&'a str>,
    pub before_date: Option<&'a str>,
    pub limit: usize,
    pub before: Option<MessageKey>,
}

/// Private provider identities. Use a scoped cursor before disclosure.
pub struct SearchPage {
    pub uid_validity: u32,
    pub messages: Vec<InboxRow>,
    pub next_before_uid: Option<u32>,
    pub incomplete: bool,
}

fn valid_day(value: &str) -> bool {
    value.len() == 10
        && value
            .parse::<NaiveDate>()
            .is_ok_and(|day| day.year() > 0 && day.to_string() == value)
}

impl SearchRequest<'_> {
    pub(crate) fn normalized_query(field: SearchField, query: &str) -> &str {
        if field == SearchField::ReceivedAt {
            query
        } else {
            headers::trim(query)
        }
    }

    pub(crate) fn valid_criteria(&self) -> bool {
        let literal = !self.query.is_empty()
            && self.query.encode_utf16().take(257).count() <= 256
            && headers::trim(self.query) == self.query;
        let dates = self.since.is_none_or(valid_day)
            && self.before_date.is_none_or(valid_day)
            && self
                .since
                .zip(self.before_date)
                .is_none_or(|(start, end)| start < end)
            && (self.field != SearchField::ReceivedAt || valid_day(self.query));
        valid_limit(self.limit) && literal && dates
    }

    pub(crate) fn allowed(&self, grants: &InboxGrants) -> bool {
        self.authorize(grants).is_ok()
    }

    fn filters_dates(&self) -> bool {
        self.field == SearchField::ReceivedAt || self.since.is_some() || self.before_date.is_some()
    }

    fn authorize(&self, grants: &InboxGrants) -> Result<MatchSource, InboxUnavailable> {
        let field = match self.field {
            SearchField::From => MatchSource::Displayed(ListField::From),
            SearchField::Subject => MatchSource::Displayed(ListField::Subject),
            SearchField::Preview => MatchSource::Displayed(ListField::Preview),
            SearchField::ReceivedAt => MatchSource::Displayed(ListField::ReceivedAt),
            SearchField::Body => MatchSource::Body,
        };
        let readable = match field {
            MatchSource::Displayed(field) => grants.lists(field),
            MatchSource::Body => grants.can_open_body(),
        };
        let granted = grants.can_list() && grants.searches(self.field) && readable;
        let dates_allowed = !self.filters_dates()
            || (grants.searches(SearchField::ReceivedAt) && grants.lists(ListField::ReceivedAt));
        if !granted || !dates_allowed || !self.valid_criteria() {
            return Err(InboxUnavailable);
        }
        Ok(field)
    }

    fn includes_day(&self, day: &str) -> bool {
        self.since.is_none_or(|start| day >= start)
            && self.before_date.is_none_or(|end| day < end)
            && (self.field != SearchField::ReceivedAt || day == self.query)
    }
}

impl ImapAccount<'_> {
    /// Use effective grants for this authenticated session. Recheck them
    /// before disclosure as well.
    pub fn search_page(
        &self,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Result<SearchPage, InboxUnavailable> {
        let started = Instant::now();
        self.search_page_with_elapsed(request, grants, still_current, || started.elapsed())
    }

    /// Supply monotonic elapsed time from before opening the connection.
    /// Socket deadlines and the wire cap still apply independently.
    pub fn search_page_with_elapsed(
        &self,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<SearchPage, InboxUnavailable> {
        self.scan_search_page(Folder::Inbox, None, request, grants, still_current, elapsed)
    }

    pub(crate) fn search_private_page(
        &self,
        folder: Folder<'_>,
        provider_id: Option<&str>,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
    ) -> Result<SearchPage, InboxUnavailable> {
        if !matches!(folder, Folder::Private { .. }) {
            return Err(InboxUnavailable);
        }
        let started = Instant::now();
        self.scan_search_page(
            folder,
            Some(PrivateFolder {
                owner: self.username,
                provider_id,
            }),
            request,
            grants,
            still_current,
            || started.elapsed(),
        )
    }

    fn scan_search_page(
        &self,
        folder: Folder<'_>,
        private: Option<PrivateFolder<'_>>,
        request: SearchRequest<'_>,
        grants: &InboxGrants,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<SearchPage, InboxUnavailable> {
        let source = request.authorize(grants)?;
        let check = || still_current().then_some(()).ok_or(InboxUnavailable);
        check()?;
        let session = self.login().map_err(|_| InboxUnavailable)?;
        let (mut inbox, candidates) = SelectedMailbox::open_folder(
            session,
            folder,
            private,
            request.before,
            WINDOW,
            &still_current,
        )
        .map_err(|_| InboxUnavailable)?;
        let eligible = inbox
            .by_date(&candidates, &request)
            .map_err(|_| InboxUnavailable)?;
        let mut scan = SearchWindow {
            request: &request,
            candidates: &candidates,
            eligible: &eligible,
            selected: Identities::new(),
            next_before_uid: None,
            incomplete: false,
        };
        match source {
            MatchSource::Displayed(field) => scan.displayed(&mut inbox, field)?,
            MatchSource::Body => scan.bodies(&mut inbox, &still_current, elapsed)?,
        }
        let fields = crate::inbox_listing::FIELDS
            .into_iter()
            .filter(|&field| grants.lists(field))
            .collect::<Vec<_>>();
        let messages = inbox
            .read_fields(&scan.selected, &fields)
            .map_err(|_| InboxUnavailable)?;
        let uid_validity = inbox.confirm().map_err(|_| InboxUnavailable)?;
        check()?;
        Ok(SearchPage {
            uid_validity,
            incomplete: scan.incomplete
                || (scan.next_before_uid.is_some() && messages.len() < request.limit),
            messages,
            next_before_uid: scan.next_before_uid,
        })
    }
}

struct SearchWindow<'a> {
    request: &'a SearchRequest<'a>,
    candidates: &'a Identities,
    eligible: &'a Identities,
    selected: Identities,
    next_before_uid: Option<u32>,
    incomplete: bool,
}

impl SearchWindow<'_> {
    fn displayed(
        &mut self,
        inbox: &mut SelectedMailbox<'_>,
        field: ListField,
    ) -> Result<(), InboxUnavailable> {
        // Never fetch the match field for more rows than could still
        // fit. After filling the page, consume known date exclusions but
        // leave the next possible match for the following page.
        let mut remaining = self.candidates.iter().rev().peekable();
        while remaining.peek().is_some() {
            let capacity = self.request.limit - self.selected.len();
            let mut batch = Identities::new();
            while let Some(&(&sequence, &uid)) = remaining.peek() {
                if self.eligible.contains_key(&sequence) {
                    if batch.len() == capacity {
                        break;
                    }
                    batch.insert(sequence, uid);
                }
                remaining.next();
                self.next_before_uid = (sequence.get() > 1).then_some(uid.get());
            }
            if batch.is_empty() {
                break;
            }
            let hits = inbox
                .matching_uids(&batch, field, self.request.query)
                .map_err(|_| InboxUnavailable)?;
            self.selected.extend(
                batch
                    .into_iter()
                    .filter(|(_, uid)| hits.contains(&uid.get())),
            );
        }
        Ok(())
    }

    fn bodies(
        &mut self,
        inbox: &mut SelectedMailbox<'_>,
        still_current: impl Fn() -> bool,
        elapsed: impl Fn() -> Duration,
    ) -> Result<(), InboxUnavailable> {
        let needle = self.request.query.to_lowercase();
        for (&sequence, &uid) in self.candidates.iter().rev() {
            if self.eligible.contains_key(&sequence) {
                if self.selected.len() == self.request.limit {
                    break;
                }
                // Guarantee forward progress even if inventory used the soft
                // budget. Pausing mid-message must leave it on the next page.
                let before_fetch = || {
                    if !still_current() {
                        return Err(BodyFailure::Unavailable);
                    }
                    if self.next_before_uid.is_some() && elapsed() >= BODY_SCAN_BUDGET {
                        return Err(BodyFailure::Paused);
                    }
                    Ok(())
                };
                let body = inbox.body_text(uid, sequence, &before_fetch);
                match body {
                    Ok(text) => {
                        if text.to_lowercase().contains(&needle) {
                            self.selected.insert(sequence, uid);
                        }
                    }
                    Err(BodyFailure::Unreadable) => self.incomplete = true,
                    Err(BodyFailure::Paused) => {
                        self.incomplete = true;
                        break;
                    }
                    Err(BodyFailure::Unavailable) => return Err(InboxUnavailable),
                }
            }
            self.next_before_uid = (sequence.get() > 1).then_some(uid.get());
        }
        Ok(())
    }
}

impl SelectedMailbox<'_> {
    pub(super) fn body_text(
        &mut self,
        uid: std::num::NonZeroU32,
        sequence: std::num::NonZeroU32,
        before_fetch: &dyn Fn() -> Result<(), BodyFailure>,
    ) -> Result<String, BodyFailure> {
        let mut reader = BodyReader::for_search(
            &mut self.session,
            uid,
            sequence,
            &mut self.count,
            &mut self.inventory,
            before_fetch,
        );
        let (target, format) = reader.select()?;
        format
            .decode(reader.read(&target)?)
            .map_err(|_| BodyFailure::Unreadable)
    }

    fn by_date(
        &mut self,
        candidates: &Identities,
        request: &SearchRequest<'_>,
    ) -> Result<Identities, MessageUnavailable> {
        if !request.filters_dates() {
            return Ok(candidates.clone());
        }
        let mut eligible = Identities::new();
        let rows = self.read_fields(candidates, &[ListField::ReceivedAt])?;
        for ((&sequence, &uid), row) in candidates.iter().rev().zip(rows) {
            let day = row
                .received_at
                .as_deref()
                .and_then(|value| value.split_once('T'))
                .map(|(day, _)| day)
                .filter(|day| valid_day(day))
                .ok_or(MessageUnavailable)?;
            if request.includes_day(day) {
                eligible.insert(sequence, uid);
            }
        }
        Ok(eligible)
    }

    fn matching_uids(
        &mut self,
        candidates: &Identities,
        field: ListField,
        query: &str,
    ) -> Result<BTreeSet<u32>, MessageUnavailable> {
        if field == ListField::ReceivedAt {
            return Ok(candidates.values().map(|uid| uid.get()).collect());
        }
        let needle = query.to_lowercase();
        let mut hits = BTreeSet::new();
        for row in self.read_fields(candidates, &[field])? {
            let displayed = match field {
                ListField::From => row.from,
                ListField::Subject => row.subject,
                ListField::Preview => row.preview,
                ListField::Read | ListField::ReceivedAt => return Err(MessageUnavailable),
            };
            if displayed.is_some_and(|text| text.to_lowercase().contains(&needle)) {
                hits.insert(row.uid);
            }
        }
        Ok(hits)
    }
}
