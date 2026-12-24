// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::RefCell;
use std::panic::catch_unwind;
use std::sync::{Mutex, TryLockError, mpsc};
use std::thread;
use std::time::Duration;

use super::ToolCompletion;

#[test]
fn successful_completion_authorizes_classifies_and_records_under_the_same_writer() {
    let writer = Mutex::new(());
    let steps = RefCell::new(Vec::new());
    let completed_at = 1_800_000_123;
    let completion = ToolCompletion {
        writer: &writer,
        take_success: &|| {
            steps.borrow_mut().push("classify");
            assert_writer_held(&writer, "classification");
            Some(completed_at)
        },
    };
    let response = completion.ordered(
        || {
            steps.borrow_mut().push("authorize");
            assert_writer_held(&writer, "final authorization");
            String::from("authorized response")
        },
        |timestamp| {
            steps.borrow_mut().push("record");
            assert_writer_held(&writer, "recording");
            assert_eq!(timestamp, completed_at);
        },
    );
    assert_eq!(response.as_deref(), Some("authorized response"));
    assert_eq!(*steps.borrow(), ["authorize", "classify", "record"]);
    assert!(
        writer.try_lock().is_ok(),
        "release the writer after recording"
    );
}

#[test]
fn unsuccessful_completion_preserves_the_response_and_does_not_record() {
    let writer = Mutex::new(());
    let steps = RefCell::new(Vec::new());
    let completion = ToolCompletion {
        writer: &writer,
        take_success: &|| {
            steps.borrow_mut().push("classify");
            None
        },
    };
    let response = completion.ordered(
        || {
            steps.borrow_mut().push("authorize");
            Err::<(), _>("tool unavailable")
        },
        |_| panic!("unsuccessful completion must not be recorded"),
    );
    assert_eq!(response, Some(Err("tool unavailable")));
    assert_eq!(*steps.borrow(), ["authorize", "classify"]);
    assert!(
        writer.try_lock().is_ok(),
        "release the writer after classification"
    );
}

#[test]
fn poisoned_writer_refuses_authorization_classification_and_recording() {
    let writer = Mutex::new(());
    assert!(
        catch_unwind(|| {
            let _guard = writer.lock().expect("initial writer lock");
            panic!("poison the writer for the refusal case");
        })
        .is_err()
    );
    assert!(writer.is_poisoned());
    let completion = ToolCompletion {
        writer: &writer,
        take_success: &|| panic!("poisoned writer must not classify"),
    };
    let response: Option<()> = completion.ordered(
        || panic!("poisoned writer must not authorize"),
        |_| panic!("poisoned writer must not record"),
    );
    assert_eq!(response, None);
}

fn assert_writer_held(writer: &Mutex<()>, step: &str) {
    thread::scope(|workers| {
        let (send, receive) = mpsc::channel();
        workers.spawn(move || {
            let unavailable = matches!(writer.try_lock(), Err(TryLockError::WouldBlock));
            send.send(unavailable)
                .expect("send the competing writer result");
        });
        let unavailable = receive
            .recv_timeout(Duration::from_secs(3))
            .expect("competing writer probe finishes");
        assert!(unavailable, "another writer entered during {step}");
    });
}
