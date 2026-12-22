// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Deserializer, de};
use std::{fmt, marker::PhantomData};

/// Require a JSON object for a record with named fields. Serde also accepts
/// a positional sequence by default. Pass the original map to the record
/// deserializer so duplicate fields remain visible.
pub fn named_fields<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}
