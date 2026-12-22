// SPDX-License-Identifier: AGPL-3.0-only

//! Extract readable text without rendering HTML or loading resources.

mod style;

use encoding_rs::WINDOWS_1252;
use html5ever::tendril::TendrilSink;
use scraper::node::Element;
use scraper::{Html, HtmlTreeSink, Node};

use crate::mail_read::{MAX_ENCODED_BYTES, MessageUnavailable};
use style::Concealment;

const MAX_HTML_NODES: usize = 8192;

const OMITTED_ELEMENTS: &[&str] = &[
    "applet", "area", "audio", "base", "button", "canvas", "datalist", "embed", "form", "head",
    "iframe", "img", "input", "link", "meta", "noscript", "object", "option", "picture", "script",
    "select", "source", "style", "template", "textarea", "title", "track", "video",
];

/// Returns only visible text under the supported local concealment rules.
pub fn extract_text(html: &str) -> Result<String, MessageUnavailable> {
    if html.len() > MAX_ENCODED_BYTES {
        return Err(MessageUnavailable);
    }

    extract_decoded_text(html)
}

pub(crate) fn extract_windows_1252_text(source: &[u8]) -> Result<String, MessageUnavailable> {
    if source.len() > MAX_ENCODED_BYTES {
        return Err(MessageUnavailable);
    }

    // A byte admitted by the wire-size limit can expand to three UTF-8
    // bytes. Apply the output limit after extracting the visible text.
    let (decoded, _) = WINDOWS_1252.decode_without_bom_handling(source);
    extract_decoded_text(&decoded)
}

fn extract_decoded_text(html: &str) -> Result<String, MessageUnavailable> {
    let document = parse_html(html)?;
    let mut concealment = Concealment::default();
    let root = document.tree.root();
    let mut pending: Vec<_> = root.children().collect();
    while let Some(node) = pending.pop() {
        if let Node::Element(element) = node.value() {
            if element.name() == "style" {
                let css = element
                    .attr("type")
                    .map_or("", |value| value.trim_matches(js_space));
                if css.is_empty() || css.eq_ignore_ascii_case("text/css") {
                    let sheet: String = node
                        .children()
                        .filter_map(|child| child.value().as_text())
                        .map(|text| &**text)
                        .collect();
                    concealment.stylesheet(&sheet)?;
                }
            } else if !is_html(element) || element.name() != "template" {
                // Template contents are stored in an inert fragment by scraper.
                pending.extend(node.children());
            }
        }
    }

    let mut pending: Vec<_> = root
        .children()
        .rev()
        .map(|node| (node, false, false))
        .collect();
    let mut output = Text::default();
    while let Some((node, closing, preformatted)) = pending.pop() {
        match node.value() {
            Node::Text(text) => output.write(text, preformatted),
            Node::Element(element) => {
                let tag = element.name();
                if !closing && (!is_html(element) || is_hidden(element, &mut concealment)?) {
                    continue;
                }
                if tag == "br" {
                    output.pending_break = (output.pending_break + 1).min(2);
                    continue;
                }

                output.pending_break = output.pending_break.max(block_break(tag));
                if closing {
                    if matches!(tag, "td" | "th") {
                        output.push(" ");
                    }
                    continue;
                }

                pending.push((node, true, preformatted));
                let preserve_space = preformatted || tag == "pre";
                if tag == "details" && element.attr("open").is_none() {
                    if let Some(summary) = node.children().find(|child| {
                        child
                            .value()
                            .as_element()
                            .is_some_and(|child| child.name() == "summary")
                    }) {
                        pending.push((summary, false, preserve_space));
                    }
                } else {
                    pending.extend(
                        node.children()
                            .rev()
                            .map(|child| (child, false, preserve_space)),
                    );
                }
            }
            _ => {}
        }
    }

    let text = output.value.trim_matches(js_space);
    if text.len() > MAX_ENCODED_BYTES {
        return Err(MessageUnavailable);
    }
    Ok(text.to_owned())
}

fn parse_html(html: &str) -> Result<Html, MessageUnavailable> {
    // html5ever builds an inert tree using the noscript mode.
    let sink = HtmlTreeSink::new(Html::new_document());
    let mut parser = html5ever::parse_document(sink, html5ever::ParseOpts::default());

    // Bound the arena during parsing. Ending feeds at potential tag boundaries
    // keeps a burst of tree construction from bypassing the budget check.
    for chunk in html.split_inclusive('>') {
        parser.process(chunk.into());
        check_nodes(&parser.tokenizer.sink.sink.0.borrow())?;
    }

    let document = parser.finish();
    check_nodes(&document)?;
    Ok(document)
}

fn check_nodes(document: &Html) -> Result<(), MessageUnavailable> {
    // The arena includes one document root and any detached or inert nodes.
    if document.tree.values().len() > MAX_HTML_NODES + 1 {
        return Err(MessageUnavailable);
    }
    Ok(())
}

fn is_html(element: &Element) -> bool {
    &*element.name.ns == "http://www.w3.org/1999/xhtml"
}

fn is_hidden(element: &Element, concealment: &mut Concealment) -> Result<bool, MessageUnavailable> {
    if OMITTED_ELEMENTS.contains(&element.name())
        || element.attr("hidden").is_some()
        || (element.name() == "dialog" && element.attr("open").is_none())
        || element
            .attr("aria-hidden")
            .is_some_and(|value| value.trim_matches(js_space).eq_ignore_ascii_case("true"))
        || concealment.matches(element)
    {
        return Ok(true);
    }

    match element.attr("style") {
        Some(style) => concealment.inline(style),
        None => Ok(false),
    }
}

fn block_break(tag: &str) -> usize {
    match tag {
        "blockquote" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" | "pre" => 2,
        "address" | "article" | "aside" | "dd" | "div" | "dl" | "dt" | "fieldset"
        | "figcaption" | "figure" | "footer" | "header" | "hr" | "li" | "main" | "nav" | "ol"
        | "section" | "table" | "tbody" | "tfoot" | "thead" | "tr" | "ul" => 1,
        _ => 0,
    }
}

fn html_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\x0c' | '\r')
}

fn js_space(character: char) -> bool {
    matches!(
        character,
        '\t'..='\r' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
            | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

#[derive(Default)]
struct Text {
    value: String,
    last_chunk: usize,
    pending_break: usize,
}

impl Text {
    fn push(&mut self, value: &str) {
        self.last_chunk = self.value.len();
        self.value.push_str(value);
    }

    fn write(&mut self, text: &str, preformatted: bool) {
        let normalized;
        let text = if preformatted {
            text
        } else {
            normalized = collapse_spaces(text);
            if self.pending_break > 0 || self.value.ends_with(' ') {
                normalized.trim_start_matches(js_space)
            } else {
                &normalized
            }
        };
        if text.is_empty() {
            return;
        }

        if self.pending_break > 0 && !self.value.is_empty() {
            let trimmed = self.value[self.last_chunk..]
                .trim_end_matches(js_space)
                .len();
            self.value.truncate(self.last_chunk + trimmed);
            self.value.push_str(if self.pending_break == 1 {
                "\n"
            } else {
                "\n\n"
            });
        }
        self.pending_break = 0;
        self.push(text);
    }
}

fn collapse_spaces(text: &str) -> String {
    let mut collapsed = String::with_capacity(text.len());
    let mut in_space = false;
    for character in text.chars() {
        if html_space(character) || character == '\u{00a0}' {
            if !in_space {
                collapsed.push(' ');
            }
            in_space = true;
        } else {
            collapsed.push(character);
            in_space = false;
        }
    }
    collapsed
}
