// SPDX-License-Identifier: AGPL-3.0-only

use super::ToolActivity;

const COMPLETED: i64 = 1_800_000_000;
const INACTIVITY_SECONDS: i64 = 30 * 24 * 60 * 60;

fn activity(completed_at: i64, bearer_expires_at: i64) -> ToolActivity<'static> {
    ToolActivity {
        session_id: "fictional-renewable-session",
        bearer_expires_at,
        completed_at,
    }
}

#[test]
fn deadline_runs_from_completion_even_when_recording_crosses_an_old_expiry() {
    let renewed_deadline = COMPLETED + INACTIVITY_SECONDS;
    for (case, bearer_deadline, current_deadline, recorded_at) in [
        ("same second", COMPLETED + 3, COMPLETED + 6, COMPLETED),
        ("after bearer", COMPLETED + 3, COMPLETED + 6, COMPLETED + 4),
        ("after family", COMPLETED + 6, COMPLETED + 3, COMPLETED + 4),
        ("after both", COMPLETED + 3, COMPLETED + 6, COMPLETED + 7),
        (
            "last eligible recording second",
            COMPLETED + 3,
            COMPLETED + 6,
            renewed_deadline - 1,
        ),
    ] {
        assert_eq!(
            activity(COMPLETED, bearer_deadline).next_deadline(current_deadline, Some(recorded_at)),
            Some(renewed_deadline),
            "{case}"
        );
    }
}

#[test]
fn completion_at_or_after_either_old_expiry_cannot_extend_the_family() {
    for (case, bearer_deadline, current_deadline) in [
        ("at bearer", COMPLETED, COMPLETED + 60),
        ("after bearer", COMPLETED - 1, COMPLETED + 60),
        ("at family", COMPLETED + 60, COMPLETED),
        ("after family", COMPLETED + 60, COMPLETED - 1),
    ] {
        assert_eq!(
            activity(COMPLETED, bearer_deadline)
                .next_deadline(current_deadline, Some(COMPLETED + 1)),
            None,
            "{case}"
        );
    }
}

#[test]
fn absent_nonpositive_or_backward_clock_cannot_extend_the_family() {
    let current_deadline = COMPLETED + 60;
    for (case, completed_at, recorded_at) in [
        ("missing recording time", COMPLETED, None),
        ("zero recording time", COMPLETED, Some(0)),
        ("negative recording time", COMPLETED, Some(-1)),
        (
            "recording precedes completion",
            COMPLETED,
            Some(COMPLETED - 1),
        ),
    ] {
        assert_eq!(
            activity(completed_at, current_deadline).next_deadline(current_deadline, recorded_at),
            None,
            "{case}"
        );
    }
    for completed_at in [0, -1] {
        assert_eq!(
            activity(completed_at, 60).next_deadline(60, Some(1)),
            None,
            "nonpositive completion at {completed_at}"
        );
    }
}

#[test]
fn recording_requires_an_increased_deadline_that_is_still_in_the_future() {
    let renewed_deadline = COMPLETED + INACTIVITY_SECONDS;
    for (case, current_deadline, recorded_at) in [
        ("equal deadline", renewed_deadline, COMPLETED + 1),
        ("earlier deadline", renewed_deadline + 1, COMPLETED + 1),
        ("at renewed expiry", COMPLETED + 60, renewed_deadline),
        ("past renewed expiry", COMPLETED + 60, renewed_deadline + 1),
    ] {
        assert_eq!(
            activity(COMPLETED, COMPLETED + 60).next_deadline(current_deadline, Some(recorded_at)),
            None,
            "{case}"
        );
    }
}

#[test]
fn maximum_representable_renewal_deadline_succeeds_and_overflow_is_refused() {
    let last_representable_completion = i64::MAX - INACTIVITY_SECONDS;
    let overflow_completion = last_representable_completion + 1;
    let earlier_deadline = overflow_completion + 1;
    assert_eq!(
        activity(last_representable_completion, earlier_deadline)
            .next_deadline(earlier_deadline, Some(last_representable_completion)),
        Some(i64::MAX)
    );
    assert_eq!(
        activity(overflow_completion, earlier_deadline)
            .next_deadline(earlier_deadline, Some(overflow_completion)),
        None
    );
}
