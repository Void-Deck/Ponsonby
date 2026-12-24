// SPDX-License-Identifier: AGPL-3.0-only

include!("scheduler/queue.rs");

#[test]
fn advances_logical_time_and_keeps_same_tick_insertion_order() {
    let mut scheduler = Scheduler::new(4);
    scheduler.schedule(8, "late");
    scheduler.schedule(3, "first");
    scheduler.schedule(3, "second");

    assert_eq!(scheduler.advance(), Ok(Some((3, "first"))));
    scheduler.schedule(0, "feedback");
    assert_eq!(scheduler.advance(), Ok(Some((3, "second"))));
    assert_eq!(scheduler.advance(), Ok(Some((3, "feedback"))));
    assert_eq!(scheduler.advance(), Ok(Some((8, "late"))));
    assert_eq!(scheduler.advance(), Ok(None));
}

#[test]
fn step_limit_stops_same_tick_feedback() {
    let mut scheduler = Scheduler::new(3);
    scheduler.schedule(0, ());

    for _ in 0..3 {
        assert_eq!(scheduler.advance(), Ok(Some((0, ()))));
        scheduler.schedule(0, ());
    }
    assert_eq!(scheduler.advance(), Err(StepLimitReached));
}
