// SPDX-License-Identifier: AGPL-3.0-only

//! Request IDs and version decisions for the three direct MCP revisions. Legacy HTTP+SSE
//! and SDK-specific legacy initialization echoes are outside this profile.

use serde_json::Value;
use std::fmt;

// Ponsonby checks the number after JSON decoding. The same safe
// integer can be written as 1000, 1000.0 or 1e3.
pub(crate) fn safe_integer(number: f64) -> Option<i64> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    if number.fract() != 0.0 || number.abs() > MAX_SAFE_INTEGER {
        return None;
    }
    Some(number as i64)
}

pub(crate) fn valid_envelope(request: &Value) -> bool {
    request["jsonrpc"] == "2.0"
        && request.as_object().is_some_and(|fields| {
            fields
                .keys()
                .all(|key| matches!(key.as_str(), "jsonrpc" | "method" | "params" | "id"))
        })
        && request.get("params").is_none_or(|params| {
            params.is_object() && params.get("_meta").is_none_or(valid_metadata)
        })
}

fn valid_metadata(meta: &Value) -> bool {
    meta.is_object()
        && meta
            .get("progressToken")
            .is_none_or(|token| request_id(token).is_some())
        && meta
            .get("io.modelcontextprotocol/related-task")
            .is_none_or(|task| task["taskId"].is_string())
}

pub(crate) fn request_id(value: &Value) -> Option<Value> {
    if value.is_string() {
        return Some(value.clone());
    }
    safe_integer(value.as_f64()?).map(Value::from)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Revision {
    March2025,
    June2025,
    November2025,
}

impl Revision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::March2025 => "2025-03-26",
            Self::June2025 => "2025-06-18",
            Self::November2025 => "2025-11-25",
        }
    }

    fn supported(value: &str) -> Option<Self> {
        [Self::March2025, Self::June2025, Self::November2025]
            .into_iter()
            .find(|revision| revision.as_str() == value)
    }

    /// An unknown proposal negotiates the latest supported revision.
    pub fn initialize(proposal: &str) -> Self {
        Self::supported(proposal).unwrap_or(Self::November2025)
    }

    /// Only the absence of the header selects the compatibility default.
    /// Reject an unsupported explicit version before dispatch.
    pub fn subsequent(header: Option<&str>) -> Result<Self, UnsupportedRevision> {
        match header {
            None => Ok(Self::March2025),
            Some(value) => Self::supported(value).ok_or(UnsupportedRevision),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct UnsupportedRevision;

impl fmt::Display for UnsupportedRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unsupported MCP protocol version.")
    }
}

impl std::error::Error for UnsupportedRevision {}
