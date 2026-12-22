// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeSet, num::NonZeroU32};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{Context, SHA256};
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;

use super::{Arguments, CalendarRequest, Grants, SearchAccess, request::instant};
use crate::{inbox_listing::random_nonce, inbox_reference::Purpose, mail_read::MessageKey};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Page {
    start: String,
    end: String,
    events: Vec<Event>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    reference: String,
    revision: String,
    start: String,
    end: String,
    title: String,
    all_day: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<String>,
}

fn opaque(s: &str) -> bool {
    (1..=1024).contains(&s.len())
        && s.bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
}

fn fold(text: &str) -> String {
    text.nfc().collect::<String>().to_lowercase()
}

pub(super) async fn page(
    grants: &Grants<'_>,
    args: &Arguments<'_>,
    access: &impl SearchAccess,
    key: &[u8; 32],
    current: impl Fn() -> bool,
) -> Option<Page> {
    // Authenticate the traversal and the enclosed snapshot token before
    // making a DAV request. In particular, never send a rejected mail
    // continuation to another provider.
    let resume = match args.cursor {
        None => None,
        Some(cursor) => {
            let (outer, inner) = cursor.split_at_checked(48)?;
            let traversal = args.binding(grants, "universal-calendar-page/v1", inner)?;
            let position = grants
                .scope
                .open_position(key, outer, Purpose::Search(&traversal))?;
            Some((position, inner))
        }
    };
    let calendar = grants.calendar?;
    let request = CalendarRequest {
        calendar,
        start_ms: args.start,
        end_ms: args.end,
    };
    let mut events = access.appointments(request, &current).await?;
    if !current() || events.len() > 4096 {
        return None;
    }
    // RFC 3339 omits empty fractional seconds. Sort instants before
    // formatting, so a whole second always precedes its fractional part.
    events.sort_unstable_by(|a, b| {
        (a.event.start_ms, a.event.end_ms, &a.reference).cmp(&(
            b.event.start_ms,
            b.event.end_ms,
            &b.reference,
        ))
    });
    let query = fold(args.query);
    let mut seen = BTreeSet::new();
    let mut hits = Vec::new();
    for item in events {
        let event = item.event;
        let details = event.details?;
        if event.end_ms < event.start_ms
            || !opaque(&item.reference)
            || !opaque(&item.revision)
            || !seen.insert(item.reference.clone())
        {
            return None;
        }
        let overlaps = if event.start_ms == event.end_ms {
            event.start_ms >= args.start
        } else {
            event.end_ms > args.start
        };
        if !overlaps || event.start_ms >= args.end {
            continue;
        }
        let location = details.location.filter(|_| calendar.location);
        if fold(&details.title).contains(&query)
            || location
                .as_deref()
                .is_some_and(|s| fold(s).contains(&query))
        {
            hits.push(Event {
                reference: item.reference,
                revision: item.revision,
                start: instant(event.start_ms)?,
                end: instant(event.end_ms)?,
                title: details.title,
                all_day: event.all_day,
                location,
            });
        }
    }
    // Re-read and check the projected matches on continuation. A moved or
    // edited member must not silently change which appointment comes next.
    let mut hash = Context::new(&SHA256);
    for hit in &hits {
        hash.update(&serde_json::to_vec(hit).ok()?);
    }
    let snapshot = BASE64_URL_SAFE_NO_PAD.encode(hash.finish());
    let binding = args.binding(grants, "universal-calendar/v1", &snapshot)?;
    let first = match resume {
        None => 0,
        Some((position, inner)) => {
            if grants
                .scope
                .open_position(key, inner, Purpose::Search(&binding))?
                != position
            {
                return None;
            }
            let index = usize::try_from(position.uid.get()).ok()?;
            if position.uid_validity != NonZeroU32::MIN || index >= hits.len() {
                return None;
            }
            index
        }
    };
    let next = first + args.limit;
    let next_cursor = if next < hits.len() {
        let position = MessageKey {
            uid_validity: NonZeroU32::MIN,
            uid: NonZeroU32::new(u32::try_from(next).ok()?)?,
        };
        let inner = grants.scope.seal_position(
            key,
            position,
            Purpose::Search(&binding),
            random_nonce()?,
        )?;
        let traversal = args.binding(grants, "universal-calendar-page/v1", &inner)?;
        let outer = grants.scope.seal_position(
            key,
            position,
            Purpose::Search(&traversal),
            random_nonce()?,
        )?;
        Some(outer + &inner)
    } else {
        None
    };
    Some(Page {
        start: instant(args.start)?,
        end: instant(args.end)?,
        events: hits.into_iter().skip(first).take(args.limit).collect(),
        next_cursor,
    })
}

/// Hash the same normalized content as the released XML reader once per
/// calendar member. A revision must change even if an ETag was reused.
pub(crate) fn event_content(data: &str) -> ring::digest::Digest {
    let normalized = data.replace("\r\n", "\n");
    ring::digest::digest(
        &SHA256,
        normalized.trim_matches([' ', '\t', '\n']).as_bytes(),
    )
}

impl CalendarRequest<'_> {
    /// Fetch just the authorized VEVENT report. Expand each verified file
    /// locally in this window, then issue session-scoped handles. Neither
    /// callback may do I/O. No occurrence can be supplied by a VTODO.
    pub async fn read(
        self,
        account: &crate::caldav::CalDavAccount<'_>,
        policy: crate::caldav::DiscoveryPolicy<'_>,
        still_current: impl Fn() -> bool,
        mut expand: impl FnMut(
            &str,
            crate::event_calendar::EventAccess,
            &str,
        ) -> Option<(String, Vec<crate::event_calendar::EventOccurrence>)>,
        mut identify: impl FnMut(
            &str,
            &str,
            &str,
            &crate::event_calendar::EventOccurrence,
        ) -> Option<(String, String)>,
    ) -> Option<Vec<super::Appointment>> {
        self.read_series(
            account,
            policy,
            still_current,
            || {},
            |data, access, zone| {
                let (uid, occurrences) = expand(data, access, zone)?;
                Some(crate::event_calendar::ExpandedEvent {
                    uid,
                    occurrences,
                    recurring: false,
                })
            },
            |name, etag, _, uid, _, event| identify(name, etag, uid, event),
        )
        .await
    }

    pub(crate) async fn read_series(
        self,
        account: &crate::caldav::CalDavAccount<'_>,
        policy: crate::caldav::DiscoveryPolicy<'_>,
        still_current: impl Fn() -> bool,
        missing: impl Fn(),
        mut expand: impl FnMut(
            &str,
            crate::event_calendar::EventAccess,
            &str,
        ) -> Option<crate::event_calendar::ExpandedEvent>,
        mut identify: impl FnMut(
            &str,
            &str,
            (&[u8], &str),
            &str,
            bool,
            &crate::event_calendar::EventOccurrence,
        ) -> Option<(String, String)>,
    ) -> Option<Vec<super::Appointment>> {
        use crate::event_calendar::EventAccess;
        if !(1..=93 * 86_400_000).contains(&self.end_ms.checked_sub(self.start_ms)?)
            || self.calendar.zone.trim().is_empty()
        {
            return None;
        }
        let access = if self.calendar.location {
            EventAccess::DetailsWithLocation
        } else {
            EventAccess::Details
        };
        let mut uids = BTreeSet::new();
        let mut appointments = Vec::new();
        account
            .event_report_observing(
                policy,
                self.calendar.collection,
                &still_current,
                missing,
                |name, etag, data| {
                    let crate::event_calendar::ExpandedEvent {
                        uid,
                        occurrences,
                        recurring,
                    } = expand(data, access, self.calendar.zone)?;
                    if uid.trim().is_empty()
                        || !uids.insert(uid.clone())
                        || occurrences.len() > 4096 - appointments.len()
                    {
                        return None;
                    }
                    let content = event_content(data);
                    for mut event in occurrences {
                        let details = event.details.as_mut()?;
                        if !self.calendar.location {
                            details.location = None;
                        }
                        let (reference, revision) = identify(
                            name,
                            etag,
                            (content.as_ref(), data),
                            &uid,
                            recurring,
                            &event,
                        )?;
                        appointments.push(super::Appointment {
                            reference,
                            revision,
                            event,
                        });
                    }
                    Some(())
                },
            )
            .await
            .ok()?;
        still_current().then_some(appointments)
    }
}
