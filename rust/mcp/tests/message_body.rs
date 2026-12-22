// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::message_body::MessageBody;
use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};

#[test]
fn decodes_quoted_printable_before_extracting_html() {
    let body = MessageBody::Html {
        charset: Charset::Utf8,
        encoding: TransferEncoding::QuotedPrintable,
    };
    let encoded = b"<p>Caf=C3=A9 =\r\n&amp; tea</p><p hidden=3D\"hidden\">private</p>";
    assert_eq!(
        body.decode(encoded.to_vec()).expect("valid encoded HTML"),
        "Café & tea"
    );
}

#[test]
fn decodes_windows_1252_as_declared() {
    let encoding = TransferEncoding::QuotedPrintable;
    let html = MessageBody::Html {
        charset: Charset::Windows1252,
        encoding,
    };
    assert_eq!(
        html.decode(b"<p>=93Caf=E9=94 =80</p>".to_vec())
            .expect("valid Windows-1252 HTML"),
        "“Café” €"
    );
}

#[test]
fn plain_text_keeps_literal_markup_after_transfer_decoding() {
    let plain = MessageBody::Plain(PlainText {
        charset: Charset::Utf8,
        encoding: TransferEncoding::QuotedPrintable,
    });
    assert_eq!(
        plain
            .decode(b"Caf=c3=a9 <p>literal</p>".to_vec())
            .expect("valid UTF-8 text"),
        "Café <p>literal</p>"
    );
}

#[test]
fn withholds_malformed_encoding_and_invalid_text() {
    for malformed in [
        b"<p>=GG</p>".as_slice(),
        b"<p>broken</p>=4",
        b"<p>=FF</p>",
        b"<p>bare\nline</p>",
        b"<p>dangling</p>=",
    ] {
        let html = MessageBody::Html {
            charset: Charset::Utf8,
            encoding: TransferEncoding::QuotedPrintable,
        };
        assert!(html.decode(malformed.to_vec()).is_err());
    }
    let html = MessageBody::Html {
        charset: Charset::UsAscii,
        encoding: TransferEncoding::QuotedPrintable,
    };
    assert!(html.decode(b"<p>=E9</p>".to_vec()).is_err());
}

#[test]
fn bounds_encoded_section_before_decoding() {
    let body = || MessageBody::Html {
        charset: Charset::UsAscii,
        encoding: TransferEncoding::QuotedPrintable,
    };
    let line = format!("{}=\r\n", "=41".repeat(24));
    let mut encoded = format!("{}{}", line.repeat(873), "a".repeat(61)).into_bytes();
    assert_eq!(encoded.len(), 65_536);
    assert_eq!(
        body()
            .decode(encoded.clone())
            .expect("at encoded size limit"),
        format!("{}{}", "A".repeat(873 * 24), "a".repeat(61))
    );
    encoded.push(b'a');
    assert!(body().decode(encoded).is_err());
}

fn flowed(delete_space: bool) -> MessageBody {
    MessageBody::Flowed {
        text: PlainText {
            charset: Charset::UsAscii,
            encoding: TransferEncoding::SevenBit,
        },
        delete_space,
    }
}

#[test]
fn joins_flowed_lines_at_the_same_quote_depth() {
    let input = concat!(
        "  First \r\n",
        " continuation.\r\n",
        "> Quoted \n",
        "> reply.\r\n",
        ">>Deeper \r\n",
        "> Back\n",
        "Last line"
    );
    assert_eq!(
        flowed(false)
            .decode(input.as_bytes().to_vec())
            .expect("valid flowed body"),
        " First continuation.\r\n> Quoted reply.\r\n>>Deeper \r\n> Back\nLast line"
    );
}

#[test]
fn delsp_yes_removes_exactly_one_space_at_a_flowed_break() {
    let input = b"First  \r\n paragraph.\nHard break.\r\nLast line.\n";
    assert_eq!(
        flowed(true)
            .decode(input.to_vec())
            .expect("valid DelSp body"),
        "First paragraph.\nHard break.\r\nLast line.\n"
    );
}

#[test]
fn retains_hard_breaks_and_the_space_at_signature_separators() {
    let input = b"> Paragraph \r\n> -- \r\n> Signature.\r\n-- \r\nUnquoted signature.";
    assert_eq!(
        flowed(false)
            .decode(input.to_vec())
            .expect("valid signatures"),
        "> Paragraph \r\n> -- \r\n> Signature.\r\n-- \r\nUnquoted signature."
    );
}

#[test]
fn windows_1252_hidden_text_does_not_consume_the_utf8_output_budget() {
    let body = || MessageBody::Html {
        charset: Charset::Windows1252,
        encoding: TransferEncoding::EightBit,
    };
    // Each byte decodes to a three-byte UTF-8 euro sign.
    let bytes = vec![0x80; 25_000];
    let mut commented = b"<!--".to_vec();
    commented.extend_from_slice(&bytes);
    commented.extend_from_slice(b"--><p>Visible.</p>");
    assert_eq!(
        body().decode(commented).expect("short visible text"),
        "Visible."
    );
    assert!(body().decode(bytes).is_err());
}
