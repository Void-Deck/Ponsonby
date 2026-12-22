// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::mail_read::MessageUnavailable;
use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};

use Charset::{UsAscii, Utf8};
use TransferEncoding::{Base64, Binary, EightBit, SevenBit};

fn decode(
    charset: Charset,
    encoding: TransferEncoding,
    encoded: &[u8],
) -> Result<String, MessageUnavailable> {
    PlainText { charset, encoding }.decode(encoded.to_vec())
}

#[test]
fn preserves_empty_sections_and_exact_plain_text() {
    for encoding in [SevenBit, EightBit, Binary, Base64] {
        assert_eq!(decode(Utf8, encoding, b"").ok().as_deref(), Some(""));
    }

    let ascii = "mail\r\n\t<tag>verbatim</tag>\x01\x7f";
    assert_eq!(
        decode(UsAscii, SevenBit, ascii.as_bytes()).ok().as_deref(),
        Some(ascii)
    );

    let utf8 = "\u{feff}Café 🚲\r\n";
    assert_eq!(
        decode(Utf8, EightBit, utf8.as_bytes()).ok().as_deref(),
        Some(utf8)
    );
    assert_eq!(
        decode(UsAscii, Binary, b"mail\0\r\n").ok().as_deref(),
        Some("mail\0\r\n")
    );
}

#[test]
fn enforces_transfer_encoding_and_charset_independently() {
    for (charset, encoding, bytes) in [
        (Utf8, SevenBit, b"A\0B".as_slice()),
        (Utf8, SevenBit, "é".as_bytes()),
        (Utf8, EightBit, b"A\0B".as_slice()),
        (Utf8, EightBit, b"escaped?\xed\xa0\x80".as_slice()), // UTF-8 surrogate
        (Utf8, Binary, b"before\xf0\x9f\x9a".as_slice()),     // truncated UTF-8
        (Utf8, Base64, b"wK8=".as_slice()),                   // overlong UTF-8
        (UsAscii, EightBit, "é".as_bytes()),
        (UsAscii, Binary, "é".as_bytes()),
        (UsAscii, Base64, b"w6k=".as_slice()),
    ] {
        assert!(
            decode(charset, encoding, bytes).is_err(),
            "charset or encoding fixture {bytes:?}"
        );
    }
}

#[test]
fn decodes_canonical_standard_base64_with_mail_whitespace() {
    for (encoded, expected) in [
        ("Zg==", "f"),
        ("Zm8=", "fo"),
        ("Zm9v", "foo"),
        ("\t77u/ YQ0K\r\nAA== ", "\u{feff}a\r\n\0"),
        ("77+/", "\u{ffff}"),
        (" \t\r\n", ""),
    ] {
        assert_eq!(
            decode(Utf8, Base64, encoded.as_bytes()).ok().as_deref(),
            Some(expected),
            "base64 fixture {encoded:?}"
        );
    }
}

#[test]
fn rejects_noncanonical_base64_alphabet_padding_and_pad_bits() {
    for encoded in [
        "77u_",       // URL-safe alphabet
        "77-/",       // URL-safe alphabet
        "Zg",         // missing both padding bytes
        "Zm8",        // missing one padding byte
        "Zg=",        // partial padding
        "Zg===",      // surplus padding
        "Zm9v=",      // padding on an already complete quartet
        "Zg==Zg==",   // padding before a later quartet
        "Z=g=",       // padding inside a quartet
        "====",       // padding without data
        "Zh==",       // nonzero low four pad bits
        "Zm9=",       // nonzero low two pad bits
        "Z\x0bg==",   // vertical tab
        "Z\x0cg==",   // form feed
        "Z\u{a0}g==", // non-ASCII space
    ] {
        assert!(
            decode(Utf8, Base64, encoded.as_bytes()).is_err(),
            "base64 fixture {encoded:?}"
        );
    }
}

#[test]
fn encoded_byte_limit_includes_whitespace_discarded_by_base64() {
    const LIMIT: usize = 65_536;
    let full = "x".repeat(LIMIT);
    let surplus = "x".repeat(LIMIT + 1);

    for encoding in [SevenBit, EightBit, Binary] {
        assert_eq!(
            decode(UsAscii, encoding, full.as_bytes()).ok().as_deref(),
            Some(full.as_str())
        );
        assert!(decode(UsAscii, encoding, surplus.as_bytes()).is_err());
    }

    let mut base64 = " ".repeat(LIMIT - 4);
    base64.push_str("Zg==");
    assert_eq!(
        decode(UsAscii, Base64, base64.as_bytes()).ok().as_deref(),
        Some("f")
    );

    base64.push('\n');
    assert!(decode(UsAscii, Base64, base64.as_bytes()).is_err());
}
