// SPDX-License-Identifier: AGPL-3.0-only

use serde::Serialize;
use serde_json::{Value, json};

use super::{Applied, CalendarEdit, Editable, Phase, Refusal, Transition, Version, Writer};
use crate::event_calendar::change::Save;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Range {
    start_ms: i64,
    end_ms: i64,
}

impl Writer<'_> {
    pub(super) async fn save(
        &self,
        request: &str,
        prior: Option<Version<'_>>,
        save: Save<'_>,
    ) -> Result<Applied, Refusal> {
        let scope = self.mac((
            "event-saves",
            self.source.store_id().ok_or(Refusal::Unavailable)?,
        ))?;
        let reference = self.mac((&scope, request))?;
        let range = Range {
            start_ms: save.start_ms,
            end_ms: save.end_ms,
        };
        let intent = self.mac((
            "save",
            save.title,
            save.location,
            &range,
            prior.map(|v| v.reference),
            prior.map(|v| v.revision),
        ))?;
        let original = self
            .ledger
            .get(&scope, &reference)
            .ok_or(Refusal::Unavailable)?;
        if original.as_ref().is_some_and(|r| {
            r.intent != intent || matches!(r.phase, Phase::Denied | Phase::Rejected)
        }) {
            return Err(Refusal::Conflict);
        }
        let fresh = original.is_none();
        let previous = match prior {
            Some(v) => {
                let existing = self.locate(v).await?;
                if original.as_ref().is_none_or(|r| r.phase == Phase::Pending)
                    && v.revision != existing.revision
                {
                    return Err(Refusal::Conflict);
                }
                Some(existing)
            }
            None => None,
        };
        // Compute the expected private fields before reserving. The claim
        // supplies a fresh UID for a create but does not affect these fields.
        let old = previous.as_ref().map(|p| &p.event);
        let now = self
            .search
            .session
            .request
            .now()
            .and_then(|s| s.checked_mul(1000))
            .ok_or(Refusal::Unavailable)?;
        let evidence = |event: &Editable| self.mac(("preserve", &reference, event.preservation()));
        let mut record = match original {
            Some(record) => record,
            None => {
                let template = save
                    .render(old.map_or("new", Editable::uid), now, old)
                    .ok_or(Refusal::Unavailable)?;
                let expected = evidence(&Editable::parse(&template).ok_or(Refusal::Unavailable)?)?;
                self.authorized(|| {
                    self.ledger
                        .reserve(&scope, &reference, &expected, &intent, Phase::Pending)
                })
                .ok_or(Refusal::Unknown)?
            }
        };
        let uid = old.map_or(record.uid.clone(), |prior| prior.uid().to_owned());
        let name = previous
            .as_ref()
            .map_or_else(|| record.name.clone(), |p| p.file.name.clone());
        if record.phase == Phase::Pending {
            let data = save.render(&uid, now, old).ok_or(Refusal::Unavailable)?;
            if evidence(&Editable::parse(&data).ok_or(Refusal::Unavailable)?)? != record.cursor {
                return Err(Refusal::Conflict);
            }
            self.dispatch(
                &mut record,
                &name,
                previous.as_ref().map(|p| &p.file),
                Some(data),
            )
            .await?;
        }
        let file = self
            .file(&self.handles.target(&name).ok_or(Refusal::Unknown)?)
            .await
            .map_err(|_| Refusal::Unknown)?;
        let event = Editable::parse(&file.data).ok_or(Refusal::Unknown)?;
        if !event.matches(&uid, &save) || evidence(&event)? != record.cursor {
            return Err(Refusal::Unknown);
        }
        let (reference, revision) = self
            .handles
            .identify(
                (save.start_ms, save.end_ms),
                &file.name,
                &file.etag,
                super::event_content(&file.data).as_ref(),
                &uid,
                None,
            )
            .ok_or(Refusal::Unknown)?;
        if prior.is_some_and(|v| v.revision == revision) {
            return Err(Refusal::Unknown);
        }
        if record.phase == Phase::Reconciling {
            self.authorized(|| self.ledger.transition(&record, Phase::Confirmed))
                .ok_or(Refusal::Unknown)?;
        }
        let mut projection = json!({"reference":reference,"revision":revision,"title":save.title,
            "start":super::super::iso(save.start_ms).ok_or(Refusal::Unknown)?,
            "end":super::super::iso(save.end_ms).ok_or(Refusal::Unknown)?,
            "editable":true, "allDay":false});
        if self.location
            && let Some(place) = event.location()
        {
            projection["location"] = Value::String(place.to_owned());
        }
        let edit = (fresh && self.dispatched.get()).then_some(CalendarEdit {
            name: file.name,
            transition: match previous {
                Some(previous) => Transition::Revised {
                    before: previous.event,
                    after: event,
                },
                None => Transition::Created(event),
            },
            location: self.location,
        });
        Ok(Applied {
            response: json!({"status":"saved","event":projection}),
            edit,
        })
    }
}
