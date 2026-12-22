// SPDX-License-Identifier: AGPL-3.0-only

//! Read managed notes from one consented, combined calendar. The host
//! supplies a live grant, confirmed claims and exact DAV membership.

mod filter;
pub(crate) mod observation;

use crate::{
    calendar_membership::{direct_name, strong_etag},
    task_calendar::{CategoryAccess, TaskFields, is_managed_uid, parse_managed_task},
};
use filter::Filters;
use observation::Note;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const PAGE: usize = 25;

/// Trusted identities scoped to the current profile, holder and calendar.
/// Any change to authority must change authorization_revision.
#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub list_ref: String,
    pub note_scope: String,
    pub authorization_revision: String,
    pub categories: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Claim {
    pub reference: String,
    pub uid: String,
    pub name: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub title: String,
    pub due: String,
    pub progress: String,
    pub status: String,
    pub categories: Option<String>,
}

/// The generation must advance on every committed observation, even
/// when all fields happen to return to the same values.
#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub generation: String,
    pub fields: Checkpoint,
}

pub struct File {
    pub name: String,
    pub etag: String,
    pub calendar: String,
}

pub struct Observation<'a> {
    pub before: Option<&'a Snapshot>,
    pub after: &'a Checkpoint,
}

/// The host must not hold a database lock across network I/O. Every effect
/// must check the supplied grant, including each individual DAV command.
pub trait TaskAccess {
    /// Unique random nonce for this key. Never repeat across restarts.
    fn nonce(&self) -> Option<[u8; 12]>;
    fn current(&self) -> Option<Grant>;
    /// Only confirmed, live, non-retired managed tasks qualify.
    fn confirmed(&self, grant: &Grant, reference: &str) -> Option<Claim>;
    /// Return at most limit live claims ordered by ascending reference.
    /// The starting reference is exclusive. Never truncate a non-final page.
    fn candidates(&self, grant: &Grant, after: Option<&str>, limit: usize) -> Option<Vec<Claim>>;
    /// When a page includes uncertain creations, promote only an exact
    /// verified original. Skip unresolved claims without extending the page.
    /// Stores returning confirmed claims only need no reconciliation.
    fn reconcile_candidate(&self, _grant: &Grant, _claim: &Claim) -> Option<bool> {
        Some(true)
    }
    /// A successful read with no prior fingerprint is Some(None).
    fn checkpoint(&self, grant: &Grant, claim: &Claim) -> Option<Option<Snapshot>>;
    /// Verify live coverage and eligibility even for a list with no claims.
    fn display_name(&self, grant: &Grant) -> Option<String>;
    /// Use the exact private collection and filtered VTODO report. Verify
    /// membership, strong ETag, provider identity and absence/retirement.
    fn read(&self, grant: &Grant, claim: &Claim) -> Option<File>;
    /// Recheck every claim, the collection and the grant under the release
    /// lock. For a single open, also compare and atomically advance its
    /// checkpoint generation, including absence. Rotate to a fresh generation
    /// on every save. Call send once under that decision, false on uncertainty.
    fn publish(
        &self,
        grant: &Grant,
        page: &[Claim],
        change: Option<Observation<'_>>,
        send: impl FnOnce(bool),
    );
}

struct Response {
    value: Value,
    claims: Vec<Claim>,
    checkpoint: Option<(Option<Snapshot>, Checkpoint)>,
}

/// No list identity, native task data or partial page survives a denial.
pub fn read_tasks(
    access: &impl TaskAccess,
    key: &[u8; 32],
    name: &str,
    args: &Value,
    send: impl FnOnce(Value),
) {
    let denied = json!({"status":"unavailable"});
    let Some(grant) = access.current().filter(Grant::valid) else {
        return send(denied);
    };
    let reader = Reader {
        access,
        grant: &grant,
        key,
    };
    let Some(response) = reader.prepare(name, args).filter(|_| reader.current()) else {
        return send(denied);
    };
    let change = response
        .checkpoint
        .as_ref()
        .map(|(before, after)| Observation {
            before: before.as_ref(),
            after,
        });
    access.publish(&grant, &response.claims, change, |allowed| {
        send(if allowed { response.value } else { denied })
    });
}

/// Validate against the advertised schema only after granting the tool.
/// Stale but well-formed references and continuations are resource failures.
pub(crate) fn valid_arguments(name: &str, args: &Value, grant: &Grant) -> bool {
    let Some(input) = args.as_object() else {
        return false;
    };
    let token = |key| {
        input
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(is_managed_uid)
    };
    match name {
        "list_task_lists" => input.is_empty(),
        "get_task" => input.len() == 2 && token("reference") && token("listRef"),
        "list_tasks" | "search_tasks" => {
            (name == "search_tasks" && !input.contains_key("listRef") || token("listRef"))
                && Filters::parse(name, input, grant).is_some()
        }
        _ => false,
    }
}

struct Reader<'a, A> {
    access: &'a A,
    grant: &'a Grant,
    key: &'a [u8; 32],
}

impl Grant {
    fn valid(&self) -> bool {
        [
            &self.list_ref,
            &self.note_scope,
            &self.authorization_revision,
        ]
        .into_iter()
        .all(|s| is_managed_uid(s))
    }
}

impl<A: TaskAccess> Reader<'_, A> {
    fn current(&self) -> bool {
        self.access.current().as_ref() == Some(self.grant)
    }

    fn prepare(&self, name: &str, args: &Value) -> Option<Response> {
        let fields = args.as_object()?;
        if name == "list_task_lists" && fields.is_empty() {
            let label = self.coverage()?;
            return Some(Response {
                value: json!({"status":"listed","lists":[{"listRef":self.grant.list_ref,"displayName":label}]}),
                claims: vec![],
                checkpoint: None,
            });
        }
        if (name != "search_tasks" || fields.contains_key("listRef"))
            && fields.get("listRef")?.as_str()? != self.grant.list_ref
        {
            return None;
        }
        match name {
            "get_task" if fields.len() == 2 => self.open(fields.get("reference")?.as_str()?),
            "list_tasks" | "search_tasks" => self.page(Filters::parse(name, fields, self.grant)?),
            _ => None,
        }
    }

    fn coverage(&self) -> Option<String> {
        let label = self.access.display_name(self.grant)?;
        (!label.trim().is_empty()
            && label.encode_utf16().count() <= 256
            && !label.chars().any(char::is_control)
            && self.current())
        .then_some(label)
    }

    fn note(&self, claim: &Claim) -> Option<Note> {
        if !is_managed_uid(&claim.reference)
            || !is_managed_uid(&claim.uid)
            || !direct_name(&claim.name)
            || !claim.name.ends_with(".ics")
            || !self.current()
            || self
                .access
                .confirmed(self.grant, &claim.reference)?
                .ne(claim)
            || !self.current()
        {
            return None;
        }
        let file = self.access.read(self.grant, claim)?;
        if file.name != claim.name || !strong_etag(&file.etag) || !self.current() {
            return None;
        }
        let categories = if self.grant.categories {
            CategoryAccess::Granted
        } else {
            CategoryAccess::Hidden
        };
        let (uid, fields) = parse_managed_task(&file.calendar, categories)?;
        if uid != claim.uid {
            return None;
        }
        Note::new(self.key, self.grant, claim, &file.etag, fields)
    }

    fn open(&self, reference: &str) -> Option<Response> {
        if !is_managed_uid(reference) {
            return None;
        }
        let claim = self.access.confirmed(self.grant, reference)?;
        if claim.reference != reference || !self.current() {
            return None;
        }
        let before = self.access.checkpoint(self.grant, &claim)?;
        self.coverage()?;
        let note = self.note(&claim)?;
        let after = note.fingerprints(self.key, self.grant, &claim)?;
        let mut value = json!({"status":"found","task":note.view()});
        if let Some(previous) = &before {
            if !is_managed_uid(&previous.generation) {
                return None;
            }
            value["changedFields"] = json!(previous.fields.changed_fields(&after)?);
        }
        Some(Response {
            value,
            claims: vec![claim],
            checkpoint: Some((before, after)),
        })
    }

    fn page(&self, filters: Filters) -> Option<Response> {
        let after = filters.resume(self.key, self.grant)?;
        self.coverage()?;
        let claims = self
            .access
            .candidates(self.grant, after.as_deref(), PAGE + 1)?;
        if claims.len() > PAGE + 1 || !self.current() {
            return None;
        }
        let mut previous = after.as_deref();
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for claim in &claims {
            if previous.is_some_and(|r| r >= claim.reference.as_str())
                || !names.insert(&claim.name)
                || !ids.insert(&claim.uid)
                || !is_managed_uid(&claim.reference)
            {
                return None;
            }
            previous = Some(&claim.reference);
        }
        let more = claims.len() > PAGE;
        let mut hits = Vec::new();
        // The lookahead also determines what the holder learns. Retain
        // it for the final eligibility check, without reading its content.
        for claim in claims.iter().take(PAGE) {
            if !self.current() {
                return None;
            }
            if !self.access.reconcile_candidate(self.grant, claim)? {
                continue;
            }
            let note = self.note(claim)?;
            if filters.matches(&note.fields, note.status()) {
                let mut task = note.view();
                if filters.search {
                    task["listRef"] = json!(self.grant.list_ref);
                }
                hits.push(task);
            }
        }
        let mut page = json!({"status":"listed","tasks":hits});
        if more {
            page["nextCursor"] = Value::String(filters.seal(
                self.key,
                self.grant,
                self.access.nonce()?,
                &claims.get(PAGE - 1)?.reference,
            )?);
        }
        Some(Response {
            value: page,
            claims,
            checkpoint: None,
        })
    }
}
