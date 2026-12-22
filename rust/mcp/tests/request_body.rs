// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::{BodyTooLarge, RequestBody};
use std::error::Error;

const LIMIT: usize = 16_384;

// Either trait would make selection of the marker type ambiguous.
const _: fn() = || {
    trait AmbiguousIfExposed<Marker> {
        fn check() {}
    }

    impl<T> AmbiguousIfExposed<()> for T {}
    impl<T: std::fmt::Debug> AmbiguousIfExposed<u8> for T {}
    impl<T: Clone> AmbiguousIfExposed<u16> for T {}

    <RequestBody as AmbiguousIfExposed<_>>::check();
};

#[test]
fn default_and_empty_chunk_yield_no_bytes() {
    assert!(RequestBody::default().into_bytes().is_empty());
    assert!(
        RequestBody::default()
            .append(&[])
            .unwrap()
            .into_bytes()
            .is_empty()
    );
}

#[test]
fn appends_bytes_in_order_without_decoding_chunks() {
    let body = RequestBody::default()
        .append(&[0x00, 0xe2])
        .unwrap()
        .append(&[])
        .unwrap()
        .append(&[0x82, 0xac, 0xff])
        .unwrap();
    assert_eq!(body.into_bytes(), [0x00, 0xe2, 0x82, 0xac, 0xff]);
}

#[test]
fn accepts_the_exact_octet_limit_and_an_empty_chunk_at_the_limit() {
    let bytes = [0xff; LIMIT];
    let body = RequestBody::default().append(&bytes).unwrap();
    assert_eq!(body.into_bytes(), bytes);

    let body = RequestBody::default()
        .append(&bytes[..LIMIT - 1])
        .unwrap()
        .append(&[0])
        .unwrap()
        .append(&[])
        .unwrap();
    let mut expected = bytes;
    expected[LIMIT - 1] = 0;
    assert_eq!(body.into_bytes(), expected);
}

#[test]
fn rejects_the_first_chunk_that_exceeds_the_octet_limit() {
    let oversized = [0xff; LIMIT + 1];
    assert!(matches!(
        RequestBody::default().append(&oversized),
        Err(BodyTooLarge)
    ));

    let body = RequestBody::default()
        .append(&oversized[..LIMIT - 1])
        .unwrap();
    assert!(matches!(body.append(&[0, 1]), Err(BodyTooLarge)));

    let body = RequestBody::default().append(&oversized[..LIMIT]).unwrap();
    assert!(matches!(body.append(&[0]), Err(BodyTooLarge)));
}

#[test]
fn overflow_error_is_a_unit_value_with_no_request_bytes_in_diagnostics() {
    fn require_error_traits<T: Error + Eq>(_: &T) {}

    const PREFIX: &str = "synthetic-accepted-bytes";
    let rejected = "synthetic-rejected-bytes";
    let body = RequestBody::default()
        .append(&[0xff; LIMIT - PREFIX.len()])
        .unwrap()
        .append(PREFIX.as_bytes())
        .unwrap();
    let Err(error) = body.append(rejected.as_bytes()) else {
        panic!("expected an overflow error");
    };

    require_error_traits(&error);
    assert_eq!(error, BodyTooLarge);
    for diagnostic in [error.to_string(), format!("{error:?}")] {
        assert!(!diagnostic.contains(PREFIX));
        assert!(!diagnostic.contains(rejected));
    }
}
