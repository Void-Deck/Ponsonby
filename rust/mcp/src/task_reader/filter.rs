// SPDX-License-Identifier: AGPL-3.0-only

use super::{Grant, TaskFields, is_managed_uid};
use crate::calendar_file::properties::release_whitespace;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

pub(super) struct Filters<'a> {
    pub search: bool,
    scoped: bool,
    cursor: Option<&'a str>,
    query: Option<String>,
    field: &'a str,
    status: Option<&'a str>,
    category: Category,
}

#[derive(serde::Serialize)]
enum Category {
    Any,
    Without,
    Exact(String),
}

// The release uses Unicode simple folding for literal /iu matching.
// Category labels use their separate NFC lower-case equality rule.
fn search_key(s: &str) -> String {
    let mapper = icu_casemap::CaseMapper::new();
    s.nfc().map(|ch| mapper.simple_fold(ch)).collect()
}

fn category_key(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase().nfc().collect()
}

impl<'a> Filters<'a> {
    pub(super) fn parse(name: &str, input: &'a Map<String, Value>, grant: &Grant) -> Option<Self> {
        let search = name == "search_tasks";
        let mut result = Self {
            search,
            scoped: input.contains_key("listRef"),
            cursor: None,
            query: None,
            field: "any",
            status: None,
            category: Category::Any,
        };
        for (name, value) in input {
            match name.as_str() {
                "listRef" => (),
                "cursor" => result.cursor = Some(value.as_str()?),
                "query" if search => {
                    let raw = value.as_str()?;
                    let q = raw.trim_matches(release_whitespace);
                    if raw.chars().any(char::is_control)
                        || q.is_empty()
                        || q.encode_utf16().count() > 256
                    {
                        return None;
                    }
                    result.query = Some(search_key(q));
                }
                "field" if search && input.contains_key("query") => {
                    let field = value.as_str()?;
                    result.field =
                        matches!(field, "title" | "progress" | "any").then_some(field)?;
                }
                "status" if search => {
                    let status = value.as_str()?;
                    result.status = Some(
                        matches!(status, "open" | "completed" | "cancelled").then_some(status)?,
                    );
                }
                "category" if search && grant.categories => {
                    result.category = if value.is_null() {
                        Category::Without
                    } else {
                        let label = value.as_str()?;
                        if label.is_empty()
                            || label.encode_utf16().count() > 64
                            || label.trim_matches(release_whitespace) != label
                            || label
                                .chars()
                                .any(|c| c.is_control() || matches!(c, ',' | ';' | '\\'))
                            || label.nfc().collect::<String>().encode_utf16().count() > 64
                        {
                            return None;
                        }
                        Category::Exact(category_key(label))
                    };
                }
                _ => return None,
            }
        }
        if search
            && result.query.is_none()
            && result.status.is_none()
            && matches!(result.category, Category::Any)
        {
            return None;
        }
        Some(result)
    }

    pub(super) fn matches(&self, fields: &TaskFields, status: &str) -> bool {
        if self.status.is_some_and(|expected| expected != status) {
            return false;
        }
        let labels = &fields.categories;
        let category = match &self.category {
            Category::Any => true,
            Category::Without => labels.is_empty(),
            Category::Exact(key) => labels.iter().any(|label| category_key(label) == *key),
        };
        category
            && self.query.as_ref().is_none_or(|text| {
                (self.field != "progress" && search_key(&fields.title).contains(text))
                    || (self.field != "title"
                        && fields
                            .progress
                            .as_ref()
                            .is_some_and(|v| search_key(v).contains(text)))
            })
    }

    // Even a page with no hits may have a continuation. Keep the last
    // examined reference private, and bind all filters to this grant.
    fn binding(&self, grant: &Grant) -> Option<Vec<u8>> {
        serde_json::to_vec(&(
            &grant.list_ref,
            &grant.note_scope,
            &grant.authorization_revision,
            grant.categories,
            self.search,
            self.scoped,
            &self.query,
            self.field,
            self.status,
            &self.category,
        ))
        .ok()
    }

    pub(super) fn seal(
        &self,
        key: &[u8; 32],
        grant: &Grant,
        nonce: [u8; 12],
        position: &str,
    ) -> Option<String> {
        let mut encrypted = position.as_bytes().to_vec();
        cipher(key)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.binding(grant)?),
                &mut encrypted,
            )
            .ok()?;
        Some(B64.encode([nonce.as_slice(), &encrypted].concat()))
    }

    pub(super) fn resume(&self, key: &[u8; 32], grant: &Grant) -> Option<Option<String>> {
        let Some(token) = self.cursor else {
            return Some(None);
        };
        if token.len() != 95 {
            return None;
        }
        let mut bytes = B64.decode(token).ok()?;
        let (nonce, payload) = bytes.split_at_mut_checked(12)?;
        let decrypted = cipher(key)?
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).ok()?,
                Aad::from(self.binding(grant)?),
                payload,
            )
            .ok()?;
        let position = std::str::from_utf8(decrypted).ok()?;
        is_managed_uid(position).then(|| Some(position.to_owned()))
    }
}

fn cipher(key: &[u8; 32]) -> Option<LessSafeKey> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"ponsonby/rust/task-cursor/v1");
    let secret = salt.extract(key);
    let key = UnboundKey::from(secret.expand(&[], &aead::AES_256_GCM).ok()?);
    Some(LessSafeKey::new(key))
}
