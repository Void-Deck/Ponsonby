// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::inbox_grants::{InboxGrants, InvalidGrants, ListField, SearchField};

const LIST_FIELDS: [ListField; 5] = [
    ListField::From,
    ListField::Subject,
    ListField::ReceivedAt,
    ListField::Read,
    ListField::Preview,
];

const SEARCH_FIELDS: [SearchField; 5] = [
    SearchField::From,
    SearchField::Subject,
    SearchField::Preview,
    SearchField::Body,
    SearchField::ReceivedAt,
];

#[test]
fn legacy_absence_preserves_only_the_existing_body_permission() {
    for (body, listing, search, read_state) in [
        (true, None, None, None),
        (false, None, None, None),
        (true, Some(0), Some(0), Some(false)),
    ] {
        let grants = InboxGrants::decode(body, listing, search, read_state)
            .expect("absent legacy grants and explicit empty grants are valid");
        assert_eq!(grants.masks(), (0, 0));
        assert_eq!(grants.can_open_body(), body);
        assert!(!grants.can_list());
        assert!(!grants.can_change_read_state());
        assert!(LIST_FIELDS.iter().all(|&field| !grants.lists(field)));
        assert!(SEARCH_FIELDS.iter().all(|&field| !grants.searches(field)));
    }
}

#[test]
fn read_state_mutation_is_independent_of_body_access_and_read_visibility() {
    for body in [false, true] {
        let grants = InboxGrants::decode(body, None, None, Some(true))
            .expect("read-state mutation can be stored without list or search grants");
        assert!(grants.can_change_read_state());
        assert_eq!(grants.can_open_body(), body);
        assert!(!grants.can_list());
        assert!(!grants.lists(ListField::Read));
        assert_eq!(grants.masks(), (0, 0));
    }
}

#[test]
fn enumeration_and_each_list_field_have_distinct_permissions() {
    for (listing, expected) in [
        (1, None),
        (3, Some(ListField::From)),
        (5, Some(ListField::Subject)),
        (9, Some(ListField::ReceivedAt)),
        (17, Some(ListField::Read)),
        (33, Some(ListField::Preview)),
    ] {
        let grants = InboxGrants::decode(false, Some(listing), None, None)
            .expect("enumeration with zero or one list field is valid");
        assert_eq!(grants.masks(), (listing, 0));
        assert!(grants.can_list());
        assert!(!grants.can_open_body());
        assert!(!grants.can_change_read_state());
        for field in LIST_FIELDS {
            assert_eq!(grants.lists(field), expected == Some(field), "{field:?}");
        }
        assert!(SEARCH_FIELDS.iter().all(|&field| !grants.searches(field)));
    }
}

#[test]
fn search_preserves_the_requested_field_and_does_not_expand_listing() {
    for (body, listing, search, expected_list_field, expected_search_field) in [
        (false, 3, 1, Some(ListField::From), SearchField::From),
        (false, 5, 2, Some(ListField::Subject), SearchField::Subject),
        (false, 33, 4, Some(ListField::Preview), SearchField::Preview),
        (true, 1, 8, None, SearchField::Body),
        (
            false,
            9,
            16,
            Some(ListField::ReceivedAt),
            SearchField::ReceivedAt,
        ),
    ] {
        let grants = InboxGrants::decode(body, Some(listing), Some(search), None)
            .expect("a search with its own prerequisite is valid");
        assert_eq!(grants.masks(), (listing, search));
        assert!(grants.can_list());
        assert_eq!(grants.can_open_body(), body);
        assert!(!grants.can_change_read_state());
        for field in LIST_FIELDS {
            assert_eq!(
                grants.lists(field),
                expected_list_field == Some(field),
                "{field:?}"
            );
        }
        for field in SEARCH_FIELDS {
            assert_eq!(grants.searches(field), field == expected_search_field);
        }
    }
}

#[test]
fn combinations_of_granted_fields_are_preserved() {
    let grants = InboxGrants::decode(true, Some(63), Some(31), Some(true))
        .expect("all independent permissions can coexist");
    assert_eq!(grants.masks(), (63, 31));
    assert!(grants.can_open_body());
    assert!(grants.can_list());
    assert!(grants.can_change_read_state());
    assert!(LIST_FIELDS.iter().all(|&field| grants.lists(field)));
    assert!(SEARCH_FIELDS.iter().all(|&field| grants.searches(field)));
}

#[test]
fn contradictory_grants_are_rejected_instead_of_repaired() {
    for (case, body, listing, search) in [
        ("list fields without enumeration", false, Some(34), None),
        (
            "body search without explicit enumeration",
            true,
            Some(0),
            Some(8),
        ),
        (
            "body search with legacy listing absent",
            true,
            None,
            Some(8),
        ),
        (
            "From search with only Subject listed",
            false,
            Some(5),
            Some(1),
        ),
        (
            "Subject search with only From listed",
            false,
            Some(3),
            Some(2),
        ),
        ("preview search with body access", true, Some(1), Some(4)),
        (
            "body search with only preview access",
            false,
            Some(33),
            Some(8),
        ),
        (
            "received-time search with only read status listed",
            false,
            Some(17),
            Some(16),
        ),
        (
            "granted From search cannot hide an unauthorized Subject search",
            false,
            Some(3),
            Some(3),
        ),
    ] {
        assert_eq!(
            InboxGrants::decode(body, listing, search, Some(true)).err(),
            Some(InvalidGrants),
            "{case}"
        );
    }
}

#[test]
fn reserved_and_high_bits_are_rejected_even_with_valid_low_bits() {
    for (listing, search) in [
        (65, 0),
        (63, 33),
        (0x1_0000_0003, 1),
        (3, 0x8000_0000_0000_0001),
    ] {
        assert_eq!(
            InboxGrants::decode(true, Some(listing), Some(search), None).err(),
            Some(InvalidGrants),
            "listing={listing:#x}, search={search:#x}"
        );
    }
}
