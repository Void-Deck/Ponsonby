// SPDX-License-Identifier: AGPL-3.0-only

//! Preserve extension metadata without interpreting it as authority.
//! The protocol checks the shape and standard fields on the parsed request.
//! Walk the original bytes too, since a JSON map would keep only the last
//! occurrence of each key, including inside a nested extension.

use serde::{Deserialize, Deserializer, de};
use std::{collections::BTreeSet, fmt};

pub(super) struct Metadata;

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Metadata)
    }
}

impl<'de> de::Visitor<'de> for Metadata {
    type Value = Self;

    fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("metadata with unique object keys")
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("duplicate metadata key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
}
