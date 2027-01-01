// SPDX-License-Identifier: AGPL-3.0-only

//! Check frame policy and rehearse a fictional approval locally. The server handles
//! only static resources and never receives an inspection result.

mod metadata;

use metadata::Metadata;
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};

use crate::protocol::{Revision, request_id, valid_envelope};

pub(crate) const TOOL: &str = "check_client_capabilities";
const URI: &str = "ui://ponsonby/client-capabilities-v2.html";
const MIME: &str = "text/html;profile=mcp-app";

pub(crate) fn available() -> bool {
    crate::session_ledger::tool_review::registered(TOOL)
}

pub(super) fn descriptor() -> Value {
    json!({
        "name": TOOL,
        "title": "Check chat compatibility",
        "description": "Show whether this chat permits passkeys. Only the user can start an optional test with a fictional email. Never accesses mail, sends messages or returns the result.",
        "inputSchema": {"type":"object", "properties":{}, "additionalProperties":false},
        "annotations": {
            "readOnlyHint":true, "destructiveHint":false, "idempotentHint":true, "openWorldHint":false
        },
        "execution":{"taskSupport":"forbidden"},
        "_meta":{"ui":{"resourceUri":URI}, "openai/outputTemplate":URI}
    })
}

// Keep the v2 card byte-for-byte stable. Only this context permits an
// embedded challenge. The issuer rehearsal must instead be top-level.
pub(crate) enum TestSite {
    Chat,
    Issuer,
}

impl TestSite {
    pub(crate) fn ceremony(self) -> String {
        let context = match self {
            Self::Chat => "client.crossOrigin === true && client.topOrigin === chat",
            Self::Issuer => {
                "(client.crossOrigin === false || client.crossOrigin === undefined) && client.topOrigin === undefined"
            }
        };
        include_str!("client_capabilities/ceremony.js").replace("{{context}}", context)
    }
}

fn card() -> Value {
    let html = include_str!("client_capabilities.html")
        .replace("{{ceremony}}", &TestSite::Chat.ceremony());
    json!({"contents":[{
        "uri": URI, "mimeType": MIME, "text": html,
        "_meta":{"ui":{
            "prefersBorder":true,
            "csp":{"connectDomains":[],"resourceDomains":[],"frameDomains":[],"baseUriDomains":[]}
        }}
    }]})
}

// Decode the bounded original bytes, keeping duplicate fields visible.
// Never accept caller-provided capabilities, results or a callback URL.
#[derive(Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "P: Deserialize<'de> + Default")
)]
struct Request<P> {
    #[serde(rename = "jsonrpc")]
    _jsonrpc: IgnoredAny,
    #[serde(rename = "method")]
    _method: IgnoredAny,
    id: Value,
    #[serde(default, deserialize_with = "crate::named_fields")]
    params: P,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    _meta: Option<Metadata>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    uri: String,
    _meta: Option<Metadata>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    #[serde(
        default,
        rename = "arguments",
        deserialize_with = "crate::named_fields"
    )]
    _arguments: Empty,
    _meta: Option<Metadata>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

pub(crate) fn response(route: &Value, body: &[u8], version: Option<&str>) -> Option<Vec<u8>> {
    Revision::subsequent(version).ok()?;
    if !available() || !valid_envelope(route) {
        return None;
    }
    let (id, result) = match route["method"].as_str()? {
        "tools/call" => {
            let request: Request<Call> = serde_json::from_slice(body).ok()?;
            if request.params.name != TOOL {
                return None;
            }
            (
                request.id,
                json!({"content":[{"type":"text","text":
                    "Only the user can see the result. Ask them to read the card’s headline and four rows. No passkey was requested. The user can try the optional test on the card. If the card or buttons are missing, open /authorize?view=passkey-test on the usual Ponsonby sign-in site in a regular browser. Never infer approval or ask for credential details."
                }]}),
            )
        }
        "resources/list" => {
            let request: Request<List> = serde_json::from_slice(body).ok()?;
            (
                request.id,
                json!({"resources":[{
                    "name":"Chat compatibility", "uri":URI, "mimeType":MIME
                }]}),
            )
        }
        "resources/templates/list" => {
            let request: Request<List> = serde_json::from_slice(body).ok()?;
            (request.id, json!({"resourceTemplates":[]}))
        }
        "resources/read" => {
            let request: Request<Read> = serde_json::from_slice(body).ok()?;
            if request.params.uri != URI {
                return None;
            }
            (request.id, card())
        }
        _ => return None,
    };
    let id = request_id(&id)?;
    Some(
        json!({"jsonrpc":"2.0", "id":id, "result":result})
            .to_string()
            .into_bytes(),
    )
}
