# Plan the Chrono migration

[RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
is a maintenance notice with no patched version. Use the already-pinned Jiff
for Ponsonby's date handling. Track the application work in
[#144](https://github.com/Void-Deck/Ponsonby/issues/144) and the remaining
IMAP dependency in [#197](https://github.com/Void-Deck/Ponsonby/issues/197).

## Notification timestamps

The reader and sender now share the [notification formatter](mcp/src/http/trial_callback/notification.rs)
for subscription deadlines and callback timestamps. It preserves UTC, three
fractional digits and the occurrence instant. Trial delivery still takes a
single clock reading for the timestamp and the signing time.

Jiff reserves space for time zone offsets at the ends of its timestamp range.
The formatter uses a repeating 400-year Gregorian cycle for UTC and restores
the original year. This preserves the previous range of −262143 through
262142, including the end of year 9999. The [sender checks](mcp/src/bin/ponsonby-stage/event_trial/webhook/tests.rs)
cover both endpoints, rollover, signed milliseconds and the exact callback
timestamp. The [installed journeys](README.md#test-event-delivery) check
the deadline format and expiry.

Other application paths still require the direct Chrono dependency.
The dependency graph and lockfile are unchanged.

## Baseline

The pinned Rust 1.100.1 toolchain resolved the following inverse graph on
`x86_64-unknown-linux-gnu` at `6208ac65c1ede2e523fda231d9784a007578199c`.
Each row lists Ponsonby's dependency path to the same `chrono 0.4.46` package.

| From `ponsonby-mcp 0.3.2` | Path to Chrono |
| --- | --- |
| Direct | `chrono 0.4.46` |
| Through the codec | `imap-codec 2.0.0-alpha.10` → `chrono` |
| Through the codec's types | `imap-codec 2.0.0-alpha.10` → `imap-types 2.0.0-alpha.8` → `chrono` |
| Through the IMAP client and codec | `imap-next 0.3.4` → `imap-codec 2.0.0-alpha.10` → `chrono` |
| Through the IMAP client and types | `imap-next 0.3.4` → `imap-codec 2.0.0-alpha.10` → `imap-types 2.0.0-alpha.8` → `chrono` |

The graph enables Chrono's `alloc` feature. Chrono depends on `num-traits
0.2.19`, whose build uses `autocfg 1.5.2`. Jiff 1.1.1 already resolves with
`alloc` and `tzdb-bundle-always`, with `jiff-core 1.1.1` and `jiff-tzdb 1.0.0`.
See the [resolved inventory](DEPENDENCIES.md) and [lockfile](Cargo.lock).

## Application boundaries

Paths in this table are relative to `mcp/src/`. Keep the parsing and formatting
rules at each boundary. Keep the persisted integers, time units, cursor bindings,
DAV values and callback bytes compatible with the released service.

| Source | Rules to carry forward |
| --- | --- |
| `calendar_file/properties.rs`, `event_calendar.rs`, `event_calendar/time.rs` | Parse compact iCalendar dates and date-times and require UTC for timestamp metadata. Keep UTC, floating, named-zone and all-day values distinct. Resolve both timed endpoints. Refuse an explicit gap or fold and an invalid day boundary. Retain all-day civil duration and timed elapsed duration. |
| `event_calendar/recurrence.rs` | Keep the `ical-rs` recurrence expansion and its civil seconds, period accounting, bounded work and completeness checks. Preserve `COUNT`, `UNTIL`, `RDATE` and `EXDATE` semantics, including skipping generated timed gaps without using a count and refusing a generated fold. |
| `event_calendar/change.rs` | Render appointment `DTSTAMP`, `DTSTART` and `DTEND` as compact UTC with whole seconds. Keep leap-second and year checks and existing edit restrictions. |
| `stored_session/appointments.rs`, `stored_session/appointments/arguments.rs`, `stored_session/appointments/mutation/request.rs` | Preserve uppercase RFC 3339 input with an offset and any number of fractional digits. Floor the instant to signed milliseconds before testing whole-second alignment on writes. Keep the three-digit UTC display for appointment and busy boundaries. |
| `universal_search/request.rs` | Keep the date-time grammar for calendar search, including up to three fractional digits, case-insensitive `T` and `Z`, offset normalization, the existing year checks and the half-open range. Emit whole seconds for aligned milliseconds and three digits otherwise, with UTC `Z` in both cases. |
| `stored_session/tasks/mutation/request.rs`, `task_calendar/fields.rs`, `task_calendar/render.rs`, `task_calendar/render/shape.rs` | Keep date-only, floating, UTC and named-local task due projections. Pass the zone identifier through for a named-local due value. Keep create input to a date or whole-second UTC. Preserve `DUE`, `DTSTAMP`, retained `DTSTART`, and shared parsing of UTC `COMPLETED`. Task due date validation and event start validation currently differ on year zero. |
| `imap/listing/search.rs`, `imap/listing.rs` | Validate canonical positive four-digit dates at the search boundary. Filter on the UTC day of `INTERNALDATE`, inclusive `since` and exclusive `before`. Listing implicitly uses a Chrono value via `imap-types`. Preserve `.000Z` and the signed six-digit UTC year when a legal local IMAP date crosses the year range. |
| `http/dispatch/events.rs`, `http/dispatch/events/live.rs`, `http/dispatch/events/live/status.rs` | Keep trial and live `refreshBefore` fixed to three fractional digits and UTC `Z`, including status and renewal. Keep the same expiry instant and invalid timestamp handling. |
| `bin/ponsonby-stage/event_trial/{delivery.rs,webhook.rs,webhook/tests.rs}` | Keep the event and trial `timestamp` fixed to three fractional digits and UTC `Z`. Preserve the occurrence instant, trial clock precision and the serialized body used for signing. |
| `http/dispatch/browser/controls.rs` | Keep browser grant expiry text in `DD Mon YYYY, hh:mm:ss UTC` form and keep the `Unknown` fallback. |

### Fit with Jiff 1.1.1

- Use Jiff civil dates and date-times for calendar fields and the existing
  bundled IANA rules to select a zone offset. Keep explicit gap and fold
  handling. Apply checked day and month arithmetic with the current recurrence
  semantics. Keep the `ical-rs` integration and existing recurrence limits.
- Keep each boundary's grammar in front of Jiff's parser. Jiff accepts a wider
  date-time syntax in several places and normalizes `:60` to `:59`. Preserve
  current leap-second rejection.
- The appointment parser consumes the full fraction. Jiff's temporal parser
  reads up to nine digits. Validate the entire input, including the offset,
  and keep at most the first nine fractional digits without rounding before
  passing a compatible spelling to Jiff. Keep the three-digit input limit
  for calendar search.
- Keep signed epoch millisecond conversion explicit. Jiff's `as_millisecond()` truncates toward zero, which can shift a
  pre-epoch sub-millisecond bound forward. Floor the conversion from signed
  nanoseconds. Preserve each output's fraction width and `Z` spelling explicitly.
  [Jiff timestamp API](https://docs.rs/jiff/1.1.1/jiff/struct.Timestamp.html)
  [Jiff date-time syntax](https://docs.rs/jiff/1.1.1/jiff/fmt/temporal/index.html)
- Keep checked integer conversions at the calendar range boundary. Jiff civil
  dates end in year 9999 and `Timestamp::MAX` leaves headroom for offsets before
  the end of that year. Calendar arithmetic needs the last seconds of 9999,
  offsets that take UTC into year 10000, and derived exclusive ends and recurrence
  period bounds in year 10000. Keep the existing 400-year rule lookup for a
  derived boundary and use its offset with the real civil day. Check the
  accepted range at the appointment, notification and browser output boundaries
  too. Where a reachable value exceeds Jiff's range, preserve it with checked
  Gregorian day and epoch arithmetic scoped to that boundary. Verify the
  full range before removing a direct Chrono use.
  [Jiff civil date source](https://docs.rs/crate/jiff/1.1.1/source/src/civil/date.rs)
  [Jiff timestamp limit](https://docs.rs/jiff/1.1.1/jiff/struct.Timestamp.html#associatedconstant.MAX)

## Compatibility checks

Run the existing suites on the baseline and the migration candidate. Use the
synthetic cases below to check both parsing and output. Have a separate test
author work from the public tool contracts and protocol standards. For exact
spellings or edge behavior that the public contract omits, establish a
released-version fixture or obtain a maintainer decision before writing tests.

| Boundary | Synthetic example and expected outcome | Existing coverage and additions |
| --- | --- | --- |
| UTC, floating and named appointment times | `DTSTART:20240310T070000Z` and `DTSTART;TZID=America/New_York:20240310T030000` identify the same instant. The floating form at `03:00` does too with that calendar zone. Reject the same local form at `02:30` in the March gap, at `01:30` in the November fold, or with seconds `60`. | `event_times` covers named and floating offsets, both endpoints, unsupported inputs and terminal years. `event_calendar` covers the UTC-only profile. |
| Recurrence | A daily New York `02:30` series starting March 9, 2024 with `COUNT=2` returns March 9 at `07:30Z` and March 11 at `06:30Z`. A generated November fold makes the result unavailable. An `EXDATE` removes an occurrence without extending `COUNT`. | `event_series` covers these rules, missing dates, bounds and incomplete series. Include a monthly recurrence at the end of 9999 if the period-boundary conversion changes. |
| All-day events | `DTSTART;VALUE=DATE:20240310` in New York covers `[05:00Z March 10, 04:00Z March 11)`, a 23-hour civil day. `99991231` in UTC ends at `253402300800000` epoch milliseconds, exclusive. Explicit input year 10000 is invalid. | `event_times` and `event_series` cover civil days, offset rollover, the exclusive derived end and unsupported starts. |
| Appointment and search API | Search `1969-12-31T23:59:59.999Z` and `1970-01-01T00:59:59.999+01:00` as equivalent inclusive bounds. A point at the exclusive end stays out. Appointment reads keep `1969-12-31T23:59:59.9999Z` in millisecond `-1`. Search rejects that fourth digit. A whole-second appointment save with `+01:00` writes compact UTC with the offset applied. | `universal_search` checks range errors, half-open filtering and literal mixed-precision output. `account_calendar.py` exercises a UTC appointment write. The signed-bound test compares UTC and numeric offsets for the same interval from −375 to +426 milliseconds. Check sub-millisecond reads and writes before changing that conversion. |
| Appointment precision | Read `1969-12-31T23:59:59.9999999999Z` as millisecond `-1`. For an otherwise valid save, `1970-01-01T00:00:00.0000000001Z` and `1970-01-01T00:00:00.0009Z` both align to second zero. Reject `1970-01-01T00:00:00.001Z` on a write. | Verify both endpoints against the released service. Keep the public whole-second guidance and test these extra spellings for compatibility. Reject a non-digit anywhere in the fraction. |
| Task due dates | Date `2024-02-29` writes `DUE;VALUE=DATE:20240229`. UTC `2024-02-29T09:15:00Z` writes `DUE:20240229T091500Z`. A provider record with `DUE;TZID=America/New_York:20240229T091500` has a local due value and a separate zone. Refuse `2023-02-29`, offsets or fractional seconds in create input. | `task_calendar` checks due projections and invalid provider dates. `task_reader` checks due and zone changes. `account_calendar.py` covers date-only create. Exercise the timed create and rejected spellings through MCP and verify the DAV values and write counts. |
| IMAP date filters | Query `[2024-02-29, 2024-03-01)`. An `INTERNALDATE` of `01-Mar-2024 00:30:00 +0100` matches and yields `2024-02-29T23:30:00.000Z`. Exclude an item at March 1 midnight UTC and reject `2023-02-29`. Listing `31-Dec-9999 23:59:59 -0100` yields `+010000-01-01T00:59:59.000Z`. A date-filtered search that reads this row returns unavailable because the UTC day lies outside years 0001–9999. | `search_messages` checks argument rejection and authorization before provider work. `imap/search.rs` and `imap_listing` exercise UTC day filtering and `INTERNALDATE` projection with local peers. Add an extended-year check when replacing the bridge. |
| Notification and browser timestamps | Format an event or expiry at epoch millisecond `0` as `1970-01-01T00:00:00.000Z` and a value at `120` as `1970-01-01T00:00:00.120Z`. Verify the exact signed payload, the deadline returned by registration and status, and the browser rendering `01 Jan 1970, 00:00:00 UTC` for epoch second `0`. | `ponsonby-stage` callback tests verify signatures and exact occurrence timestamps. `event_trial.py` and `live_events.py` check deadline spelling and behavior. Add a browser summary check with a fixed clock when migrating browser controls. |

The wire references are [RFC 5545 date-time](https://www.rfc-editor.org/rfc/rfc5545.html#section-3.3.5),
[RFC 5545 recurrence](https://www.rfc-editor.org/rfc/rfc5545.html#section-3.3.10),
[RFC 3339 date-time](https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6)
and [RFC 3501 IMAP grammar](https://www.rfc-editor.org/rfc/rfc3501.html#section-9).
Use the project's released MCP tool descriptions for the narrower input rules
and the [installed notification journeys](README.md#test-event-delivery)
for the callback and subscription boundaries.

## IMAP follow-up and delivery

As of 2026-12-31, the published `imap-codec 2.0.0-alpha.10` and
`imap-types 2.0.0-alpha.8` both require Chrono with default features disabled.
The codec enables `alloc`. `imap-next 0.3.4` enables the codec's default features. The [upstream codec manifest](https://github.com/duesee/imap-codec/blob/b8a0654067d6a492535fd642d65fc4146d7d9190/imap-codec/Cargo.toml)
and [types manifest](https://github.com/duesee/imap-codec/blob/b8a0654067d6a492535fd642d65fc4146d7d9190/imap-types/Cargo.toml)
still show required Chrono dependencies. [Upstream #752](https://github.com/duesee/imap-codec/issues/752)
tracks removal. [Part 1](https://github.com/duesee/imap-codec/pull/753) merged
date fixes. [Part 2](https://github.com/duesee/imap-codec/pull/755) is open and
removes the codec's own dependency. The `imap-types` removal is planned for a
third change. No compatible published update removes both edges.

The Ponsonby Rust dependency maintainer owns the remaining IMAP work.
[#197](https://github.com/Void-Deck/Ponsonby/issues/197) tracks the IMAP
pins and the `INTERNALDATE` bridge. Check upstream #752 during dependency triage and when a
new IMAP version ships. Adopt a released, compatible codec and types pair in a
separate PR. Verify protocol behavior with the existing IMAP and Outbox suites,
including receipt handling and the date bridge checks above.

1. From `rust/`, capture `cargo tree --frozen --target x86_64-unknown-linux-gnu -i chrono`
   and the [normal and build graph](DEPENDENCIES.md). Retain the revision and
   baseline results from the release suites.
2. Migrate the first-party parsers and formatters, then the calendar civil
   arithmetic and recurrence conversions. Update the sender test assertions
   independently. Keep the temporary dependency on the IMAP date representation
   at the adapter. Remove the direct Chrono manifest entry when the code and
   tests no longer import it. Keep the Jiff, tzdb and unrelated dependency pins
   steady.
3. Rerun the inverse tree. It should still report Chrono through IMAP and no
   direct edge from `ponsonby-mcp`. Compare the resolved features and lockfile,
   update the inventory with any changes, and record the remaining paths in the
   follow-up. Run the [release build and test commands](../README.md#build-and-test),
   the [contributor checks](../CONTRIBUTING.md#before-submitting) and the
   relevant installed calendar, IMAP and notification journeys.
4. After the separate IMAP update, repeat the graph, inventory and release
   checks. Verify that neither the Linux AMD64 graph nor `Cargo.lock` contains
   Chrono before closing the transitive follow-up. Review any lockfile and
   feature changes against the IMAP update.
