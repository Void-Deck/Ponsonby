// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::html::extract_text;

#[test]
fn returns_readable_text_in_document_order() {
    let source = concat!(
        "<p>Caf&eacute; &amp; tea with <em>friends</em>.</p>",
        "<p>See <a href='https://tracker.invalid/hidden-url'>the agenda</a>.</p>",
        "<ul><li>First item</li><li>Second item</li></ul>"
    );
    assert_eq!(
        extract_text(source).expect("readable HTML"),
        "Café & tea with friends.\n\nSee the agenda.\n\nFirst item\nSecond item"
    );
}

#[test]
fn omits_hidden_subtrees_and_non_body_content() {
    let source = concat!(
        "<!doctype html><html><head><title>private title</title>",
        "<style>.quiet { display: none } #silent { visibility: hidden } ",
        "aside { opacity: 0 }</style></head><body>",
        "<p>One <span hidden='false'><strong>private hidden</strong></span>",
        "<span aria-hidden='true'>private aria</span>",
        "<span class='other quiet'>private class</span>",
        "<span id='silent'>private id</span>",
        "<span style='DISPLAY: NoNe !important'>private display</span>",
        "<span style='visibility:hidden'>private visibility</span>",
        "<span style='opacity: 0'>private opacity</span>",
        "<script>private script</script><img alt='private image' src='https://tracker.invalid/pixel'></p>",
        "<form action='https://tracker.invalid/form'>private form</form>",
        "<aside><p>private tag</p></aside>",
        "<p aria-hidden='false'>Two</p></body></html>"
    );
    assert_eq!(
        extract_text(source).expect("supported hiding"),
        "One\n\nTwo"
    );
}

#[test]
fn withholds_when_a_local_hiding_selector_is_unsupported() {
    let source = concat!(
        "<style>p > span { display: none }</style>",
        "<p>Public <span>private</span></p>"
    );
    assert!(extract_text(source).is_err());
}

#[test]
fn bounds_input_in_utf8_bytes_even_for_invisible_text() {
    let markup = "<p></p>".len();
    let text = "é".repeat((65_536 - markup) / "é".len());
    let at_limit = format!("<p>{text}x</p>");
    assert_eq!(at_limit.len(), 65_536);
    assert_eq!(
        extract_text(&at_limit).expect("at byte limit"),
        format!("{text}x")
    );

    let hidden_text = "é".repeat(32_769);
    let over_limit = format!("<p>Readable</p><!--{hidden_text}-->");
    assert!(extract_text(&over_limit).is_err());
}

#[test]
fn bounds_the_document_even_when_extraction_returns_little_text() {
    let source = |count| format!("<p>Public</p><div hidden>{}</div>", "<i></i>".repeat(count));
    assert_eq!(
        extract_text(&source(8_000)).expect("within node budget"),
        "Public"
    );
    let over_limit = source(8_193);
    assert!(over_limit.len() < 65_536);
    assert!(extract_text(&over_limit).is_err());
}

#[test]
fn omits_content_with_a_nested_computed_hiding_value() {
    let source = concat!(
        "<p>Before</p>",
        "<div style='height:round(down,1px,var(--step))'><p>Private</p></div>",
        "<p>After</p>"
    );
    assert_eq!(
        extract_text(source).expect("extract surrounding visible text"),
        "Before\n\nAfter"
    );
}
