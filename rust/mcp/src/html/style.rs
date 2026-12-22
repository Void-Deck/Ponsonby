// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};

use cssparser::{ParseError, Parser, Token};
use scraper::node::Element;

use super::{html_space, js_space};
use crate::mail_read::MessageUnavailable;

const MAX_STYLE_ITEMS: usize = 4096;
const MAX_STYLE_TOKENS: usize = 32_768;
const MAX_STYLE_DEPTH: usize = 32;

#[derive(Default)]
pub(super) struct Concealment {
    tags: HashSet<String>,
    classes: HashMap<String, HashSet<String>>,
    ids: HashMap<String, HashSet<String>>,
    budget: StyleBudget,
}

impl Concealment {
    pub(super) fn stylesheet(&mut self, sheet: &str) -> Result<(), MessageUnavailable> {
        if !has_style_syntax(sheet) {
            return Ok(());
        }

        let sheet = sheet.trim_matches(js_space);
        let sheet = sheet.strip_prefix("<!--").unwrap_or(sheet);
        let sheet = sheet.strip_suffix("-->").unwrap_or(sheet);
        let terms = tokenize(sheet, &mut self.budget).map_err(|_| MessageUnavailable)?;
        self.resolve(sheet, &terms, Scope::Sheet)
            .map_err(|_| MessageUnavailable)?;

        Ok(())
    }

    pub(super) fn inline(&mut self, style: &str) -> Result<bool, MessageUnavailable> {
        if !has_style_syntax(style) {
            return Ok(false);
        }

        let answer = tokenize(style, &mut self.budget)
            .and_then(|terms| self.resolve(style, &terms, Scope::Inline));
        match answer {
            Ok(hidden) => Ok(hidden),
            Err(StyleFailure::Ambiguous) => Ok(true),
            Err(StyleFailure::Limit) => Err(MessageUnavailable),
        }
    }

    pub(super) fn matches(&self, element: &Element) -> bool {
        let tag = element.name();
        self.tags.contains("*")
            || self.tags.contains(tag)
            || element.attr("id").is_some_and(|id| {
                self.ids
                    .get(id)
                    .is_some_and(|tags| tags.contains("") || tags.contains(tag))
            })
            || element.attr("class").is_some_and(|classes| {
                classes.split(html_space).any(|class| {
                    self.classes
                        .get(class)
                        .is_some_and(|tags| tags.contains("") || tags.contains(tag))
                })
            })
    }

    fn resolve(&mut self, source: &str, terms: &[Term<'_>], scope: Scope) -> StyleResult<bool> {
        let mut hidden = false;
        let mut start = 0;
        for (end, term) in terms.iter().enumerate() {
            let prefix = &terms[start..end];
            match term.token {
                Token::Semicolon => {
                    hidden |= self.declaration(source, prefix, scope)?;
                }
                Token::CurlyBracketBlock if !is_custom_property(prefix) => {
                    self.rule(source, prefix, term, scope)?;
                }
                _ => continue,
            }
            start = end + 1;
        }
        hidden |= self.declaration(source, &terms[start..], scope)?;
        Ok(hidden)
    }

    fn declaration(&mut self, source: &str, terms: &[Term<'_>], scope: Scope) -> StyleResult<bool> {
        let Some(first) = terms.first() else {
            return Ok(false);
        };
        self.budget.item()?;
        if matches!(first.token, Token::AtKeyword(_)) && !matches!(scope, Scope::Inline) {
            // At-rules without a body, including imports, never load resources.
            return Ok(false);
        }
        let [property, colon, value @ ..] = terms else {
            return Err(StyleFailure::Ambiguous);
        };
        let Token::Ident(name) = &property.token else {
            return Err(StyleFailure::Ambiguous);
        };
        if !matches!(colon.token, Token::Colon) {
            return Err(StyleFailure::Ambiguous);
        }

        let hidden = source[property.start..property.end].contains('\\')
            || may_conceal(&name.to_ascii_lowercase(), without_priority(value), source);

        // A hiding declaration directly in an at-rule has no element selector.
        if hidden && matches!(scope, Scope::Sheet | Scope::Group { .. }) {
            return Err(StyleFailure::Ambiguous);
        }
        Ok(hidden)
    }

    fn rule(
        &mut self,
        source: &str,
        prelude: &[Term<'_>],
        block: &Term<'_>,
        scope: Scope,
    ) -> StyleResult<()> {
        self.budget.item()?;
        if matches!(scope, Scope::Inline) {
            return Err(StyleFailure::Ambiguous);
        }
        let first = prelude.first().ok_or(StyleFailure::Ambiguous)?;
        let standalone = scope.accepts_selectors();
        if let Token::AtKeyword(name) = &first.token {
            let name = name.to_ascii_lowercase();
            let keyframes = name == "keyframes" || name.ends_with("-keyframes");
            self.resolve(
                source,
                &block.children,
                Scope::Group {
                    selectors: standalone && !keyframes,
                },
            )?;
        } else if self.resolve(source, &block.children, Scope::Rule)? {
            if !standalone {
                return Err(StyleFailure::Ambiguous);
            }
            for selector in source[first.start..block.start].split(',') {
                self.add_selector(selector.trim_matches(js_space))?;
            }
        }
        Ok(())
    }

    fn add_selector(&mut self, selector: &str) -> StyleResult<()> {
        let separator = selector.find(['.', '#']);
        let tag = separator.map_or(selector, |index| &selector[..index]);
        if !tag.is_empty() && tag != "*" && !is_tag_name(tag) {
            return Err(StyleFailure::Ambiguous);
        }

        match separator {
            Some(index) => {
                let (punctuation, name) = selector[index..].split_at(1);
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                {
                    return Err(StyleFailure::Ambiguous);
                }
                let selectors = if punctuation == "." {
                    &mut self.classes
                } else {
                    &mut self.ids
                };
                let tag = if tag == "*" { "" } else { tag };
                selectors
                    .entry(name.to_owned())
                    .or_default()
                    .insert(tag.to_ascii_lowercase());
            }
            None if !tag.is_empty() => {
                self.tags.insert(tag.to_ascii_lowercase());
            }
            None => return Err(StyleFailure::Ambiguous),
        }
        Ok(())
    }
}

fn has_style_syntax(source: &str) -> bool {
    source.contains([':', '\\'])
}

fn is_tag_name(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_custom_property(terms: &[Term<'_>]) -> bool {
    matches!(
        terms,
        [Term { token: Token::Ident(name), .. }, Term { token: Token::Colon, .. }, ..]
            if name.starts_with("--")
    )
}

#[derive(Clone, Copy)]
enum Scope {
    Sheet,
    Group { selectors: bool },
    Rule,
    Inline,
}

impl Scope {
    fn accepts_selectors(self) -> bool {
        match self {
            Self::Sheet => true,
            Self::Group { selectors } => selectors,
            Self::Rule | Self::Inline => false,
        }
    }
}

struct StyleBudget {
    items: usize,
    tokens: usize,
}

impl Default for StyleBudget {
    fn default() -> Self {
        Self {
            items: MAX_STYLE_ITEMS,
            tokens: MAX_STYLE_TOKENS,
        }
    }
}

impl StyleBudget {
    fn item(&mut self) -> StyleResult<()> {
        self.items = self.items.checked_sub(1).ok_or(StyleFailure::Limit)?;
        Ok(())
    }

    fn token(&mut self) -> StyleResult<()> {
        self.tokens = self.tokens.checked_sub(1).ok_or(StyleFailure::Limit)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum StyleFailure {
    Ambiguous,
    Limit,
}

type StyleResult<T> = Result<T, StyleFailure>;

struct Term<'i> {
    token: Token<'i>,
    start: usize,
    end: usize,
    children: Vec<Term<'i>>,
}

fn tokenize<'i>(source: &'i str, budget: &mut StyleBudget) -> StyleResult<Vec<Term<'i>>> {
    let mut input = Parser::new(source);
    read_terms(&mut input, source, budget, 0).map_err(|error| match error.kind {
        cssparser::ParseErrorKind::Custom(reason) => reason,
        cssparser::ParseErrorKind::Basic(_) => StyleFailure::Ambiguous,
    })
}

fn read_terms<'i>(
    input: &mut Parser<'i>,
    source: &'i str,
    budget: &mut StyleBudget,
    depth: usize,
) -> Result<Vec<Term<'i>>, ParseError<StyleFailure>> {
    if depth > MAX_STYLE_DEPTH {
        return Err(ParseError::custom(StyleFailure::Limit));
    }
    let mut terms = Vec::new();
    loop {
        let start = input.position().byte_index();
        let Ok(token) = input.next_including_whitespace_and_comments().cloned() else {
            return Ok(terms);
        };
        budget.token().map_err(ParseError::custom)?;
        let end = input.position().byte_index();
        if matches!(token, Token::WhiteSpace(_)) {
            continue;
        }
        if matches!(token, Token::Comment(_)) {
            if !source[start..end].ends_with("*/") {
                return Err(ParseError::custom(StyleFailure::Ambiguous));
            }
            budget.item().map_err(ParseError::custom)?;
            continue;
        }
        if token.is_parse_error() || is_unterminated(&token, &source[start..end]) {
            return Err(ParseError::custom(StyleFailure::Ambiguous));
        }

        let closer = match token {
            Token::CurlyBracketBlock => Some(b'}'),
            Token::SquareBracketBlock => Some(b']'),
            Token::ParenthesisBlock | Token::Function(_) => Some(b')'),
            _ => None,
        };
        let children = if let Some(closer) = closer {
            input.parse_nested_block(|block| {
                let terms = read_terms(block, source, budget, depth + 1)?;
                // CSS syntax normally accepts EOF inside a block. Here an
                // unterminated rule cannot establish safe visibility.
                if source.as_bytes().get(block.position().byte_index()) != Some(&closer) {
                    return Err(ParseError::custom(StyleFailure::Ambiguous));
                }
                Ok(terms)
            })?
        } else {
            Vec::new()
        };
        terms.push(Term {
            token,
            start,
            end,
            children,
        });
    }
}

fn is_unterminated(token: &Token<'_>, source: &str) -> bool {
    match token {
        Token::QuotedString(_) => {
            source.len() < 2 || source.as_bytes().first() != source.as_bytes().last()
        }
        Token::UnquotedUrl(_) => !source.ends_with(')'),
        _ => false,
    }
}

fn without_priority<'a, 'i>(value: &'a [Term<'i>]) -> &'a [Term<'i>] {
    match value {
        [
            value @ ..,
            Term {
                token: Token::Delim('!'),
                ..
            },
            Term {
                token: Token::Ident(priority),
                ..
            },
        ] if priority.eq_ignore_ascii_case("important") => value,
        _ => value,
    }
}

fn may_conceal(property: &str, value: &[Term<'_>], source: &str) -> bool {
    let uncertain = || has_computed_value(value, source);
    match property {
        "display" => uncertain() || has_keyword(value, "none", source),
        "visibility" => {
            uncertain()
                || has_keyword(value, "hidden", source)
                || has_keyword(value, "collapse", source)
        }
        "content-visibility" => uncertain() || has_keyword(value, "hidden", source),
        "mso-hide" => uncertain() || has_keyword(value, "all", source),
        "opacity" => alpha_may_hide(value),
        "font-size" | "line-height" | "height" | "max-height" | "width" | "max-width" => {
            uncertain() || matches!(value, [term] if is_zero(&term.token))
        }
        "color" | "-webkit-text-fill-color" => uncertain() || color_may_hide(value),
        "filter" | "-webkit-filter" | "mask" | "mask-image" | "-webkit-mask"
        | "-webkit-mask-image" => !has_keyword(value, "none", source),
        "left" | "right" | "top" | "bottom" | "text-indent" => matches!(
            value,
            [term] if length(&term.token).is_some() && source[term.start..term.end].starts_with('-')
        ),
        "clip" | "clip-path" => {
            !has_keyword(value, "auto", source) && !has_keyword(value, "none", source)
        }
        _ => false,
    }
}

fn has_computed_value(terms: &[Term<'_>], source: &str) -> bool {
    terms.iter().any(|term| {
        let escaped = source[term.start..term.end].contains('\\');
        let computed = matches!(
            &term.token,
            Token::Function(name)
                if cssparser::match_ignore_ascii_case! { name,
                    "var" | "env" | "calc" | "min" | "max" | "clamp" => true,
                    _ => false,
                }
        );
        escaped || computed || has_computed_value(&term.children, source)
    })
}

fn has_keyword(value: &[Term<'_>], keyword: &str, source: &str) -> bool {
    matches!(value, [Term { token: Token::Ident(_), start, end, .. }]
        if source[*start..*end].eq_ignore_ascii_case(keyword))
}

fn is_zero(token: &Token<'_>) -> bool {
    length(token) == Some(0.0)
}

fn length(token: &Token<'_>) -> Option<f32> {
    match token {
        Token::Number { value, .. } | Token::Dimension { value, .. } => Some(*value),
        Token::Percentage { unit_value, .. } => Some(*unit_value),
        _ => None,
    }
}

fn alpha_may_hide(value: &[Term<'_>]) -> bool {
    match value {
        [
            Term {
                token: Token::Number { value, .. },
                ..
            },
        ] => *value <= 0.0,
        [
            Term {
                token: Token::Percentage { unit_value, .. },
                ..
            },
        ] => *unit_value <= 0.0,
        _ => true,
    }
}

fn color_may_hide(value: &[Term<'_>]) -> bool {
    let [term] = value else {
        return true;
    };
    match &term.token {
        Token::Ident(word) if word.bytes().all(|byte| byte.is_ascii_alphabetic()) => {
            word.eq_ignore_ascii_case("transparent")
        }
        Token::Hash(hex) | Token::IDHash(hex)
            if (3..=8).contains(&hex.len()) && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            (hex.len() == 4 && hex.ends_with('0')) || (hex.len() == 8 && hex.ends_with("00"))
        }
        Token::Function(name)
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "rgb"
                    | "rgba"
                    | "hsl"
                    | "hsla"
                    | "hwb"
                    | "lab"
                    | "lch"
                    | "oklab"
                    | "oklch"
                    | "color"
            ) =>
        {
            if term.children.iter().any(|channel| {
                matches!(channel.token, Token::Function(_) | Token::ParenthesisBlock)
            }) {
                return true;
            }
            let mut slash = term
                .children
                .split(|channel| matches!(channel.token, Token::Delim('/')));
            let channels = slash.next().unwrap_or_default();
            if let Some(alpha) = slash.next() {
                return slash.next().is_some() || alpha_may_hide(alpha);
            }
            let mut comma = channels.split(|channel| matches!(channel.token, Token::Comma));
            comma
                .nth(3)
                .is_some_and(|alpha| comma.next().is_some() || alpha_may_hide(alpha))
        }
        _ => true,
    }
}
