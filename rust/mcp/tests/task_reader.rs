// SPDX-License-Identifier: AGPL-3.0-only

#[path = "task_reader/fixture.rs"]
mod fixture;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ponsonby_mcp::task_reader::{Checkpoint, Snapshot};
use serde_json::{Value, json};

use fixture::{
    BeforePublish, LIST_NAME, ManagedTask, PrivateList, calendar, fixture_identity, list_ref,
};

const POSTCARDS: &str = "SUMMARY:Folder of postcards\r\n";
const REVISION: &str = "z2HaV-KGwfneF0op-j7StS1arO3CbgCZNNi76FG0T7E";

fn get_args(index: usize) -> Value {
    json!({"listRef": list_ref(), "reference": fixture_identity("R", index)})
}

fn unavailable() -> Value {
    json!({"status": "unavailable"})
}

fn references(result: &Value) -> Vec<&str> {
    assert_eq!(result["status"], "listed");
    result["tasks"]
        .as_array()
        .expect("task array")
        .iter()
        .map(|task| task["reference"].as_str().expect("opaque task reference"))
        .collect()
}

fn next_cursor(result: &Value) -> &str {
    let cursor = result["nextCursor"].as_str().expect("opaque continuation");
    assert!(!cursor.is_empty());
    cursor
}

#[test]
fn discovers_the_exact_private_list_and_proves_an_empty_list_is_current() {
    let list = PrivateList::new(false, vec![]);
    assert_eq!(
        list.call("list_task_lists", &json!({})),
        json!({"status": "listed", "lists": [{"listRef": list_ref(), "displayName": LIST_NAME}]}),
    );
    assert_eq!(
        list.call("list_tasks", &json!({"listRef": list_ref()})),
        json!({"status": "listed", "tasks": []}),
    );
    assert_eq!(
        list.call("search_tasks", &json!({"status": "completed"})),
        json!({"status": "listed", "tasks": []}),
    );
    list.coverage_available.set(false);
    for (tool, args) in [
        ("list_task_lists", json!({})),
        ("list_tasks", json!({"listRef": list_ref()})),
        ("search_tasks", json!({"status": "completed"})),
    ] {
        assert_eq!(list.call(tool, &args), unavailable(), "{tool}");
    }
    assert!(list.reads.borrow().is_empty());
    assert_eq!(list.checkpoint_reads.get(), 0);
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn rejects_invalid_calls_foreign_lists_and_unknown_references_without_reading_native_files() {
    let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
    let foreign_list = fixture_identity("L", 2);
    for (tool, args) in [
        ("list_task_lists", json!([])),
        ("list_task_lists", json!({"listRef": list_ref()})),
        ("list_tasks", json!({})),
        ("list_tasks", json!({"listRef": foreign_list})),
        ("list_tasks", json!({"listRef": list_ref(), "cursor": 5})),
        ("list_tasks", json!({"listRef": list_ref(), "raw": true})),
        (
            "get_task",
            json!({"listRef": list_ref(), "reference": "short"}),
        ),
        (
            "get_task",
            json!({"listRef": foreign_list, "reference": fixture_identity("R", 1)}),
        ),
        ("get_task", get_args(2)),
        ("search_tasks", json!({})),
        ("search_tasks", json!({"field": "title", "status": "open"})),
        ("search_tasks", json!({"query": "\t  "})),
        ("search_tasks", json!({"query": "letter\u{1f}box"})),
        ("search_tasks", json!({"query": "x".repeat(257)})),
        (
            "search_tasks",
            json!({"query": "postcards", "field": "description"}),
        ),
        ("search_tasks", json!({"status": "OPEN"})),
        ("search_tasks", json!({"category": " Cars"})),
        ("search_tasks", json!({"category": "Cars,Trips"})),
        ("search_tasks", json!({"category": "x".repeat(65)})),
        ("search_tasks", json!({"category": []})),
        (
            "search_tasks",
            json!({"listRef": foreign_list, "status": "open"}),
        ),
        ("delete_task", get_args(1)),
    ] {
        assert_eq!(list.call(tool, &args), unavailable(), "{tool} {args}");
    }
    list.grant.replace(None);
    for (tool, args) in [
        ("list_task_lists", json!({})),
        ("list_tasks", json!({"listRef": list_ref()})),
        ("search_tasks", json!({"status": "open"})),
        ("get_task", get_args(1)),
    ] {
        assert_eq!(list.call(tool, &args), unavailable(), "{tool}");
    }
    assert!(list.reads.borrow().is_empty());
    assert_eq!(list.checkpoint_reads.get(), 0);
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn projects_release_312_fields_and_uses_compatible_revision_and_checkpoint_bytes() {
    let task = ManagedTask::new(
        1,
        concat!(
            "SUMMARY:Folder of postcards\r\n",
            "DUE;TZID=Fixture/Local-1:20410205T091500\r\n",
            "X-PONSONBY-PROGRESS:Waiting for a reply\r\n",
            "CATEGORIES:Cars,Cafe\u{301}\r\n",
            "DESCRIPTION:Private fixture description\r\n",
            "URL:https://example.invalid/fixture-private-task\r\n",
        ),
    );
    let list = PrivateList::new(true, vec![task]);
    let expected_task = json!({
        "reference": fixture_identity("R", 1),
        "revision": REVISION,
        "title": "Folder of postcards",
        "status": "open",
        "due": "2041-02-05T09:15:00",
        "dueTimeZone": "Fixture/Local-1",
        "progress": "Waiting for a reply",
        "categories": ["Cars", "Café"],
    });
    let first_list = list.call("list_tasks", &json!({"listRef": list_ref()}));
    assert_eq!(
        first_list,
        json!({"status": "listed", "tasks": [expected_task]})
    );
    assert_eq!(list.checkpoint_reads.get(), 0);
    assert_eq!(list.checkpoint_writes.get(), 0);
    assert_eq!(
        list.call("get_task", &get_args(1)),
        json!({"status": "found", "task": expected_task}),
    );
    let checkpoint = list.tasks[0].checkpoint.borrow();
    let checkpoint = &checkpoint
        .as_ref()
        .expect("first open stored a comparison")
        .fields;
    // Fixed reference values from the #312 JSON and HMAC formula.
    assert_eq!(
        checkpoint.title,
        "nPh1DaebRBxv6cQ3Dm7JiofIvg_47pFX2ubcpdRYtpk"
    );
    assert_eq!(
        checkpoint.due,
        "3qNGF1yvy4dHqVnLM0JrF-Hs5HH6SbQk1gzVHoCv9OA"
    );
    assert_eq!(
        checkpoint.status,
        "rDJhXHo6yNMtogk9UojfqBWez3cJzivCOCfsEWm5nx8"
    );
    assert_eq!(
        checkpoint.progress,
        "y0hswNyXVrvOlKP7IrKrLL1yBPxXLECuO3M51Usz6z0"
    );
    assert_eq!(
        checkpoint.categories.as_deref(),
        Some("r0sTUGobJioAY4n4s7zKgLWWh6uGqTLjT9LHk5fWGQI")
    );
    assert_eq!(list.checkpoint_writes.get(), 1);
}

#[test]
fn search_matches_nfc_literal_text_in_the_selected_fields_and_applies_status() {
    let list = PrivateList::new(
        true,
        vec![
            ManagedTask::new(1, "SUMMARY:Café [map]\r\nDESCRIPTION:Hidden phrase\r\n"),
            ManagedTask::new(
                2,
                "SUMMARY:Postcards\r\nX-PONSONBY-PROGRESS:Cafe\u{301} [map]\r\n",
            ),
            ManagedTask::new(3, "SUMMARY:Café [map]\r\nSTATUS:COMPLETED\r\n"),
            ManagedTask::new(4, "SUMMARY:Café map\r\nSTATUS:CANCELLED\r\n"),
        ],
    );
    let reference_one = fixture_identity("R", 1);
    let reference_two = fixture_identity("R", 2);
    let reference_three = fixture_identity("R", 3);
    let reference_four = fixture_identity("R", 4);
    for (filters, expected) in [
        (
            json!({"query": "  CAFE\u{301} [MAp]  ", "status": "open"}),
            vec![reference_one.as_str(), reference_two.as_str()],
        ),
        (
            json!({"query": "CAFE\u{301} [MAp]", "field": "title", "status": "open"}),
            vec![reference_one.as_str()],
        ),
        (
            json!({"query": "CAFÉ [MAP]", "field": "progress", "status": "open"}),
            vec![reference_two.as_str()],
        ),
        (
            json!({"query": "CAFÉ [MAP]", "field": "any", "status": "completed"}),
            vec![reference_three.as_str()],
        ),
        (
            json!({"status": "cancelled"}),
            vec![reference_four.as_str()],
        ),
        (json!({"query": "Hidden phrase"}), vec![]),
    ] {
        let result = list.call("search_tasks", &filters);
        assert_eq!(references(&result), expected, "{filters}");
        for task in result["tasks"].as_array().expect("task array") {
            assert_eq!(task["listRef"], list_ref());
        }
    }
    assert_eq!(list.checkpoint_reads.get(), 0);
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn text_uses_release_312_unicode_simple_folding_and_category_keys_stay_lowercase() {
    let list = PrivateList::new(
        true,
        vec![
            ManagedTask::new(1, "SUMMARY:Greek ΟΣ\r\nCATEGORIES:σ\r\n"),
            ManagedTask::new(
                2,
                "SUMMARY:Maps\r\nX-PONSONBY-PROGRESS:Pack ος\r\nCATEGORIES:ς\r\n",
            ),
            ManagedTask::new(3, "SUMMARY:İ\r\nX-PONSONBY-PROGRESS:İ\r\n"),
            ManagedTask::new(4, "SUMMARY:i\r\nX-PONSONBY-PROGRESS:i\r\n"),
        ],
    );
    for (filters, expected) in [
        (json!({"query": "Σ", "field": "title"}), &[1][..]),
        (json!({"query": "ς", "field": "title"}), &[1][..]),
        (json!({"query": "Σ", "field": "progress"}), &[2][..]),
        (json!({"query": "σ", "field": "progress"}), &[2][..]),
        (json!({"query": "i", "field": "any"}), &[4][..]),
        (json!({"query": "İ", "field": "any"}), &[3][..]),
        (json!({"category": "Σ"}), &[1][..]),
        (json!({"category": "ς"}), &[2][..]),
    ] {
        let expected: Vec<_> = expected
            .iter()
            .map(|index| fixture_identity("R", *index))
            .collect();
        assert_eq!(
            references(&list.call("search_tasks", &filters)),
            expected,
            "{filters}"
        );
    }
}

#[test]
fn a_cursor_accepts_simple_fold_equivalents_and_rejects_dotted_i_substitution() {
    let mut tasks: Vec<_> = (1..=25)
        .map(|index| ManagedTask::new(index, POSTCARDS))
        .collect();
    tasks.push(ManagedTask::new(
        26,
        "SUMMARY:Ος and İ\r\nX-PONSONBY-PROGRESS:ΟΣ and İ\r\n",
    ));
    let list = PrivateList::new(true, tasks);
    let first = list.call("search_tasks", &json!({"query": "Σ", "field": "progress"}));
    assert!(references(&first).is_empty());
    let continuation = list.call(
        "search_tasks",
        &json!({"query": "ς", "field": "progress", "cursor": next_cursor(&first)}),
    );
    assert_eq!(references(&continuation), [fixture_identity("R", 26)]);

    let first = list.call("search_tasks", &json!({"query": "İ", "field": "title"}));
    assert!(references(&first).is_empty());
    let cursor = next_cursor(&first);
    list.reads.borrow_mut().clear();
    let changed = list.call(
        "search_tasks",
        &json!({"query": "i", "field": "title", "cursor": cursor}),
    );
    assert_eq!(changed, unavailable());
    assert!(list.reads.borrow().is_empty());
    let unchanged = list.call(
        "search_tasks",
        &json!({"query": "İ", "field": "title", "cursor": cursor}),
    );
    assert_eq!(references(&unchanged), [fixture_identity("R", 26)]);
}

#[test]
fn categories_require_a_grant_and_match_whole_labels_or_explicit_uncategorized() {
    let list = PrivateList::new(
        true,
        vec![
            ManagedTask::new(1, "SUMMARY:Sort\r\nCATEGORIES:Cars,Cafe\u{301}\r\n"),
            ManagedTask::new(
                2,
                "SUMMARY:Check\r\nCATEGORIES:Cars and bikes\r\nSTATUS:COMPLETED\r\n",
            ),
            ManagedTask::new(3, "SUMMARY:File\r\n"),
        ],
    );
    let reference_one = fixture_identity("R", 1);
    let reference_three = fixture_identity("R", 3);
    for (filters, expected) in [
        (json!({"category": "cArS"}), vec![reference_one.as_str()]),
        (
            json!({"category": "CAFÉ", "query": "sort", "status": "open"}),
            vec![reference_one.as_str()],
        ),
        (json!({"category": "cars", "status": "completed"}), vec![]),
        (json!({"category": null}), vec![reference_three.as_str()]),
        (json!({"query": "Cars"}), vec![]),
    ] {
        let result = list.call("search_tasks", &filters);
        assert_eq!(references(&result), expected, "{filters}");
        if expected == [reference_three.as_str()] {
            assert!(result["tasks"][0].get("categories").is_none());
        }
    }
    list.grant
        .borrow_mut()
        .as_mut()
        .expect("fixture grant")
        .categories = false;
    list.reads.borrow_mut().clear();
    for filters in [
        json!({"category": "cars"}),
        json!({"category": null, "status": "open"}),
    ] {
        assert_eq!(list.call("search_tasks", &filters), unavailable());
    }
    assert!(list.reads.borrow().is_empty());
    for (tool, args) in [
        ("list_tasks", json!({"listRef": list_ref()})),
        ("search_tasks", json!({"query": "Sort"})),
        ("get_task", get_args(1)),
    ] {
        let result = list.call(tool, &args);
        let task = if tool == "get_task" {
            assert_eq!(result["status"], "found");
            &result["task"]
        } else {
            assert_eq!(result["status"], "listed");
            &result["tasks"][0]
        };
        assert_eq!(task["title"], "Sort");
        assert!(task.get("categories").is_none());
        assert!(!result.to_string().contains("Cars"));
    }
}

#[test]
fn continues_an_empty_search_page_and_bounds_native_reads_per_page() {
    let mut tasks: Vec<_> = (1..=25)
        .map(|index| ManagedTask::new(index, POSTCARDS))
        .collect();
    tasks.push(ManagedTask::new(26, "SUMMARY:Find the café panorama\r\n"));
    let list = PrivateList::new(true, tasks);
    let first = list.call(
        "search_tasks",
        &json!({"query": "CAFE\u{301} panorama", "field": "title"}),
    );
    assert!(references(&first).is_empty());
    let cursor = next_cursor(&first);
    let last_examined = fixture_identity("R", 25);
    for plaintext in ["panorama", last_examined.as_str()] {
        assert!(!cursor.contains(plaintext));
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(cursor) {
            assert!(
                !decoded
                    .windows(plaintext.len())
                    .any(|bytes| bytes == plaintext.as_bytes()),
                "cursor carried readable search data after Base64 decoding",
            );
        }
    }
    let expected_reads: Vec<_> = (1..=25).map(|index| fixture_identity("R", index)).collect();
    assert_eq!(*list.reads.borrow(), expected_reads);
    list.reads.borrow_mut().clear();
    let second = list.call(
        "search_tasks",
        &json!({"query": "café PANORAMA", "field": "title", "cursor": cursor}),
    );
    assert_eq!(references(&second), [fixture_identity("R", 26)]);
    assert_eq!(second["tasks"][0]["listRef"], list_ref());
    assert!(second.get("nextCursor").is_none());
    assert_eq!(*list.reads.borrow(), [fixture_identity("R", 26)]);

    let first = list.call("list_tasks", &json!({"listRef": list_ref()}));
    assert_eq!(references(&first), expected_reads);
    let second = list.call(
        "list_tasks",
        &json!({"listRef": list_ref(), "cursor": next_cursor(&first)}),
    );
    assert_eq!(references(&second), [fixture_identity("R", 26)]);
    assert!(second.get("nextCursor").is_none());
    assert_eq!(list.checkpoint_reads.get(), 0);
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn rejects_cursors_rebound_to_another_method_filter_grant_or_key() {
    let tasks = (1..=26)
        .map(|index| ManagedTask::new(index, POSTCARDS))
        .collect();
    let list = PrivateList::new(true, tasks);
    let first = list.call(
        "search_tasks",
        &json!({"query": "postcards", "status": "open", "field": "title", "category": null}),
    );
    let cursor = next_cursor(&first);
    let correct = json!({"query": "postcards", "status": "open", "field": "title", "category": null, "cursor": cursor});
    let replacement = if cursor.starts_with('A') { "B" } else { "A" };
    let mut tampered = correct.clone();
    tampered["cursor"] = json!(format!(
        "{replacement}{}",
        cursor.chars().skip(1).collect::<String>()
    ));

    list.reads.borrow_mut().clear();
    for args in [
        tampered,
        json!({"query": "card", "status": "open", "field": "title", "category": null, "cursor": cursor}),
        json!({"query": "postcards", "status": "completed", "field": "title", "category": null, "cursor": cursor}),
        json!({"query": "postcards", "status": "open", "field": "progress", "category": null, "cursor": cursor}),
        json!({"query": "postcards", "status": "open", "field": "title", "cursor": cursor}),
        json!({"query": "postcards", "status": "open", "field": "title", "category": "Cars", "cursor": cursor}),
    ] {
        assert_eq!(list.call("search_tasks", &args), unavailable(), "{args}");
    }
    assert_eq!(
        list.call(
            "list_tasks",
            &json!({"listRef": list_ref(), "cursor": cursor})
        ),
        unavailable()
    );
    assert_eq!(
        list.call_with_key(&[18; 32], "search_tasks", &correct),
        unavailable()
    );

    let original = list.grant.borrow().clone().expect("fixture grant");
    let mut changed_revision = original.clone();
    changed_revision.authorization_revision = fixture_identity("A", 2);
    let mut changed_scope = original.clone();
    changed_scope.note_scope = fixture_identity("S", 2);
    let mut changed_list = original.clone();
    changed_list.list_ref = fixture_identity("L", 2);
    for grant in [changed_revision, changed_scope, changed_list] {
        list.grant.replace(Some(grant));
        assert_eq!(list.call("search_tasks", &correct), unavailable());
    }
    assert!(list.reads.borrow().is_empty());
    list.grant.replace(Some(original));
    assert_eq!(
        references(&list.call("search_tasks", &correct)),
        [fixture_identity("R", 26)]
    );
}

#[test]
fn listing_and_searching_native_edits_preserve_the_last_open_comparison() {
    let task = ManagedTask::new(
        1,
        "SUMMARY:Folder of postcards\r\nDUE;VALUE=DATE:20410205\r\nX-PONSONBY-PROGRESS:Waiting\r\nCATEGORIES:Cars\r\n",
    );
    let list = PrivateList::new(true, vec![task]);
    let first = list.call("get_task", &get_args(1));
    assert_eq!(first["status"], "found");
    assert!(first.get("changedFields").is_none());
    list.tasks[0].edit(
        "SUMMARY:Sort maps\r\nDUE:20410206T111000Z\r\nSTATUS:COMPLETED\r\nX-PONSONBY-PROGRESS:Filed\r\nCATEGORIES:Trips\r\n",
    );
    let reads = list.checkpoint_reads.get();
    let listed = list.call("list_tasks", &json!({"listRef": list_ref()}));
    let searched = list.call("search_tasks", &json!({"query": "maps"}));
    assert_eq!(listed["tasks"][0]["title"], "Sort maps");
    assert_eq!(searched["tasks"][0]["title"], "Sort maps");
    assert_eq!(list.checkpoint_reads.get(), reads);
    assert_eq!(list.checkpoint_writes.get(), 1);

    let reopened = list.call("get_task", &get_args(1));
    assert_eq!(reopened["status"], "found");
    assert_eq!(reopened["task"]["due"], "2041-02-06T11:10:00Z");
    assert_eq!(reopened["task"]["status"], "completed");
    assert_eq!(reopened["task"]["progress"], "Filed");
    assert_eq!(reopened["task"]["categories"], json!(["Trips"]));
    assert_ne!(reopened["task"]["revision"], first["task"]["revision"]);
    assert_eq!(
        reopened["changedFields"],
        json!(["title", "due", "status", "progress", "categories"]),
    );
    assert_eq!(list.checkpoint_writes.get(), 2);
    let repeated = list.call("get_task", &get_args(1));
    assert_eq!(repeated["task"], reopened["task"]);
    assert_eq!(repeated["changedFields"], json!([]));
}

#[test]
fn compares_due_zone_and_ignores_changes_to_hidden_categories_and_omitted_fields() {
    let list = PrivateList::new(
        false,
        vec![ManagedTask::new(
            1,
            "SUMMARY:Sort café maps\r\nDUE;TZID=Fixture/Local-1:20410205T091500\r\nCATEGORIES:Cars\r\n",
        )],
    );
    assert_eq!(list.call("get_task", &get_args(1))["status"], "found");
    assert!(
        list.tasks[0]
            .checkpoint
            .borrow()
            .as_ref()
            .expect("checkpoint")
            .fields
            .categories
            .is_none()
    );
    list.grant
        .borrow_mut()
        .as_mut()
        .expect("fixture grant")
        .categories = true;
    list.tasks[0].edit(
        "SUMMARY:Sort cafe\u{301} maps\r\nDUE;TZID=Fixture/Local-2:20410205T091500\r\nCATEGORIES:Trips\r\nDESCRIPTION:Discard private prose\r\n",
    );
    let now_visible = list.call("get_task", &get_args(1));
    assert_eq!(now_visible["changedFields"], json!(["due"]));
    assert_eq!(now_visible["task"]["categories"], json!(["Trips"]));
    assert_eq!(now_visible["task"]["dueTimeZone"], "Fixture/Local-2");

    list.grant
        .borrow_mut()
        .as_mut()
        .expect("fixture grant")
        .categories = false;
    list.tasks[0].edit(
        "SUMMARY:Sort café maps\r\nDUE;TZID=Fixture/Local-2:20410205T091500\r\nCATEGORIES:Maps\r\nDESCRIPTION:Another private note\r\n",
    );
    let now_hidden = list.call("get_task", &get_args(1));
    assert_eq!(now_hidden["changedFields"], json!([]));
    assert!(now_hidden["task"].get("categories").is_none());
    assert!(
        list.tasks[0]
            .checkpoint
            .borrow()
            .as_ref()
            .expect("checkpoint")
            .fields
            .categories
            .is_none()
    );
}

#[test]
fn withholds_the_entire_page_if_one_file_is_missing_misbound_or_ambiguous() {
    for defect in [
        "missing file",
        "wrong name",
        "wrong UID",
        "wrong component",
        "weak ETag",
        "ambiguous title",
    ] {
        let list = PrivateList::new(
            true,
            vec![
                ManagedTask::new(1, POSTCARDS),
                ManagedTask::new(2, POSTCARDS),
            ],
        );
        let task = &list.tasks[1];
        {
            let mut evidence = task.file.borrow_mut();
            let file = evidence.as_mut().expect("fixture file");
            match defect {
                "missing file" => *evidence = None,
                "wrong name" => file.name = list.tasks[0].claim.name.clone(),
                "wrong UID" => file.calendar = calendar(&list.tasks[0].claim.uid, POSTCARDS),
                "wrong component" => file.calendar = file.calendar.replace("VTODO", "VEVENT"),
                "weak ETag" => file.etag = "W/\"weak-fixture-etag\"".to_owned(),
                "ambiguous title" => {
                    file.calendar = calendar(&task.claim.uid, "SUMMARY:First\r\nSUMMARY:Second\r\n")
                }
                _ => unreachable!("unknown fixture defect"),
            }
        }
        for (tool, args) in [
            ("list_tasks", json!({"listRef": list_ref()})),
            ("search_tasks", json!({"query": "postcards"})),
            ("get_task", get_args(2)),
        ] {
            list.reads.borrow_mut().clear();
            assert_eq!(list.call(tool, &args), unavailable(), "{tool}: {defect}");
            assert!(
                list.reads.borrow().contains(&task.claim.reference),
                "{tool}: {defect}"
            );
        }
        assert_eq!(list.checkpoint_writes.get(), 0, "{defect}");
    }
}

#[test]
fn a_failed_live_coverage_or_checkpoint_check_cannot_disclose_a_native_task() {
    let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
    list.coverage_available.set(false);
    assert_eq!(list.call("get_task", &get_args(1)), unavailable());
    assert_eq!(list.checkpoint_writes.get(), 0);
    list.coverage_available.set(true);
    let reads = list.checkpoint_reads.get();
    list.checkpoint_available.set(false);
    assert_eq!(list.call("get_task", &get_args(1)), unavailable());
    assert!(list.checkpoint_reads.get() > reads);
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn a_grant_withdrawn_at_handoff_blocks_results_including_a_checkpoint_update() {
    for (tool, args) in [
        ("list_task_lists", json!({})),
        ("list_tasks", json!({"listRef": list_ref()})),
        ("search_tasks", json!({"query": "postcards"})),
        ("get_task", get_args(1)),
    ] {
        let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
        list.before_publish.set(Some(BeforePublish::Revoke));
        assert_eq!(list.call(tool, &args), unavailable(), "{tool}");
        assert!(
            list.grant.borrow().is_none(),
            "never reached handoff: {tool}"
        );
        assert!(list.tasks[0].checkpoint.borrow().is_none(), "{tool}");
        assert_eq!(list.checkpoint_writes.get(), 0, "{tool}");
    }
}

#[test]
fn retiring_an_examined_member_at_handoff_blocks_even_an_empty_search_page() {
    let tasks = (1..=26)
        .map(|index| ManagedTask::new(index, POSTCARDS))
        .collect();
    let list = PrivateList::new(true, tasks);
    list.before_publish
        .set(Some(BeforePublish::Retire(fixture_identity("R", 25))));
    assert_eq!(
        list.call("search_tasks", &json!({"query": "panorama"})),
        unavailable()
    );
    assert_eq!(list.reads.borrow().len(), 25);
    assert_eq!(list.call("get_task", &get_args(25)), unavailable());
    assert_eq!(list.checkpoint_writes.get(), 0);
}

#[test]
fn retiring_the_lookahead_claim_at_handoff_withholds_the_page_and_cursor() {
    for (tool, args) in [
        ("list_tasks", json!({"listRef": list_ref()})),
        ("search_tasks", json!({"query": "panorama"})),
    ] {
        let tasks = (1..=26)
            .map(|index| ManagedTask::new(index, POSTCARDS))
            .collect();
        let list = PrivateList::new(true, tasks);
        list.before_publish
            .set(Some(BeforePublish::Retire(fixture_identity("R", 26))));
        assert_eq!(list.call(tool, &args), unavailable(), "{tool}");
        let first_page: Vec<_> = (1..=25).map(|index| fixture_identity("R", index)).collect();
        assert_eq!(*list.reads.borrow(), first_page, "{tool}");
        assert_eq!(list.call("get_task", &get_args(26)), unavailable());
        let refreshed = list.call(tool, &args);
        let expected = if tool == "list_tasks" {
            first_page
        } else {
            Vec::new()
        };
        assert_eq!(references(&refreshed), expected, "{tool}");
        assert!(refreshed.get("nextCursor").is_none(), "{tool}");
        assert_eq!(list.checkpoint_writes.get(), 0, "{tool}");
    }
}

#[test]
fn an_open_cannot_overwrite_a_concurrent_newer_checkpoint_or_disclose_a_stale_comparison() {
    let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
    assert_eq!(list.call("get_task", &get_args(1))["status"], "found");
    let newer = Snapshot {
        generation: fixture_identity("G", 9),
        fields: Checkpoint {
            title: fixture_identity("T", 9),
            due: fixture_identity("D", 9),
            progress: fixture_identity("P", 9),
            status: fixture_identity("S", 9),
            categories: Some(fixture_identity("C", 9)),
        },
    };
    list.tasks[0].edit("SUMMARY:Later postcard title\r\n");
    list.before_publish
        .set(Some(BeforePublish::AdvanceCheckpoint(newer.clone())));
    assert_eq!(list.call("get_task", &get_args(1)), unavailable());
    assert_eq!(list.checkpoint_writes.get(), 1);
    assert!(list.tasks[0].checkpoint.borrow().as_ref() == Some(&newer));
}

#[test]
fn unchanged_successful_opens_still_advance_the_checkpoint_generation() {
    let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
    assert_eq!(list.call("get_task", &get_args(1))["status"], "found");
    let first = list.tasks[0]
        .checkpoint
        .borrow()
        .clone()
        .expect("first snapshot");
    let repeated = list.call("get_task", &get_args(1));
    let second = list.tasks[0]
        .checkpoint
        .borrow()
        .clone()
        .expect("second snapshot");
    assert_eq!(repeated["status"], "found");
    assert_eq!(repeated["changedFields"], json!([]));
    assert!(second.fields == first.fields);
    assert_ne!(second.generation, first.generation);
    assert_eq!(list.checkpoint_writes.get(), 2);
}

#[test]
fn equal_fingerprints_from_a_concurrent_open_cannot_replace_a_newer_snapshot() {
    let baseline = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
    assert_eq!(baseline.call("get_task", &get_args(1))["status"], "found");
    let known = baseline.tasks[0]
        .checkpoint
        .borrow()
        .clone()
        .expect("matching fields");
    let newer = Snapshot {
        generation: fixture_identity("G", 9),
        fields: known.fields,
    };
    for has_previous_open in [false, true] {
        let list = PrivateList::new(true, vec![ManagedTask::new(1, POSTCARDS)]);
        if has_previous_open {
            assert_eq!(list.call("get_task", &get_args(1))["status"], "found");
            let stored = list.tasks[0].checkpoint.borrow();
            let stored = stored.as_ref().expect("previous snapshot");
            assert!(stored.fields == newer.fields);
            assert_ne!(stored.generation, newer.generation);
        }
        let writes = list.checkpoint_writes.get();
        list.before_publish
            .set(Some(BeforePublish::AdvanceCheckpoint(newer.clone())));
        assert_eq!(
            list.call("get_task", &get_args(1)),
            unavailable(),
            "previous open was {has_previous_open}",
        );
        assert_eq!(list.checkpoint_writes.get(), writes);
        assert!(list.tasks[0].checkpoint.borrow().as_ref() == Some(&newer));
    }
}

#[test]
fn page_cursor_issuance_requires_a_nonce_and_uses_fresh_opaque_values() {
    let tasks = (1..=26)
        .map(|index| ManagedTask::new(index, POSTCARDS))
        .collect();
    let list = PrivateList::new(true, tasks);
    let short_search = list.call("search_tasks", &json!({"query": "X"}));
    let long_search = list.call("search_tasks", &json!({"query": "X".repeat(256)}));
    assert_eq!(
        next_cursor(&short_search).len(),
        next_cursor(&long_search).len()
    );
    let args = json!({"listRef": list_ref()});
    let first = list.call("list_tasks", &args);
    let second = list.call("list_tasks", &args);
    assert_eq!(first["tasks"], second["tasks"]);
    let first_cursor = next_cursor(&first);
    let second_cursor = next_cursor(&second);
    assert_ne!(first_cursor, second_cursor);
    for cursor in [first_cursor, second_cursor] {
        assert!(!cursor.contains(&fixture_identity("R", 25)));
        let final_page = list.call(
            "list_tasks",
            &json!({"listRef": list_ref(), "cursor": cursor}),
        );
        assert_eq!(references(&final_page), [fixture_identity("R", 26)]);
    }
    list.next_nonce.set(None);
    assert_eq!(list.call("list_tasks", &args), unavailable());
}

#[test]
fn narrowing_a_grant_at_handoff_cannot_disclose_old_categories() {
    let list = PrivateList::new(
        true,
        vec![ManagedTask::new(
            1,
            "SUMMARY:Sort maps\r\nCATEGORIES:Trips\r\n",
        )],
    );
    list.before_publish
        .set(Some(BeforePublish::NarrowCategories));
    assert_eq!(list.call("get_task", &get_args(1)), unavailable());
    assert!(
        !list
            .grant
            .borrow()
            .as_ref()
            .expect("fixture grant")
            .categories
    );
    assert_eq!(list.checkpoint_writes.get(), 0);

    let allowed = list.call("get_task", &get_args(1));
    assert_eq!(allowed["status"], "found");
    assert_eq!(allowed["task"]["title"], "Sort maps");
    assert!(allowed["task"].get("categories").is_none());
    assert!(allowed.get("changedFields").is_none());
}
