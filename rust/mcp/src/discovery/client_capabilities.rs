// SPDX-License-Identifier: AGPL-3.0-only

//! Check frame policy and rehearse a fictional approval locally. The server handles
//! only static resources and never receives an inspection result.

mod metadata;

#[cfg(not(feature = "approval-rehearsal"))]
use metadata::Metadata;
#[cfg(feature = "approval-rehearsal")]
pub(crate) use metadata::Metadata;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};

use crate::protocol::{Revision, request_id, valid_envelope};

pub(crate) const TOOL: &str = "check_client_capabilities";
const URI: &str = "ui://ponsonby/client-capabilities-v7.html";
const MIME: &str = "text/html;profile=mcp-app";

pub(crate) fn available() -> bool {
    crate::session_ledger::tool_review::registered(TOOL)
}

pub(super) fn descriptor() -> Value {
    json!({
        "name": TOOL,
        "title": "Check chat compatibility",
        "description": "Check passkey support in chat or on the sign-in site. Only the user can try approving a fictional email. Never accesses mail, sends messages or returns the result.",
        "inputSchema": {"type":"object", "properties":{}, "additionalProperties":false},
        "annotations": {
            "readOnlyHint":true, "destructiveHint":false, "idempotentHint":true, "openWorldHint":false
        },
        "execution":{"taskSupport":"forbidden"},
        "_meta":{"ui":{"resourceUri":URI}, "openai/outputTemplate":URI}
    })
}

// Keep the signed frame checks distinct even when using the same test key.
pub(crate) enum TestSite {
    Chat,
    Issuer,
}

impl TestSite {
    pub(crate) fn ceremony(self) -> String {
        let matches_frame = match self {
            Self::Chat => "matchesChatFrame(client)",
            Self::Issuer => "hasSameOriginFrameFields(client)",
        };
        include_str!("client_capabilities/ceremony.js").replace("{{matchesFrame}}", matches_frame)
    }
}

// ChatGPT assigns the sandbox from the complete registered MCP endpoint.
// Never derive either site from caller-supplied metadata or request headers.
pub(crate) fn widget_origin(resource: &str) -> String {
    let hash = digest(&SHA256, resource.as_bytes());
    let prefix = u128::from_be_bytes(hash.as_ref()[..16].try_into().expect("SHA-256 prefix"));
    format!("https://mcp-endpoint-{prefix:032x}.web-sandbox.oaiusercontent.com")
}

fn card(issuer: &str, resource: &str, chat_enabled: bool) -> Option<Value> {
    // Only a canonical HTTPS DNS authority can appear in the test link.
    crate::mailcow_https::Origin::parse(issuer)?;
    let html = include_str!("client_capabilities.html")
        .replace(
            "{{diagnostics}}",
            include_str!("client_capabilities/diagnostics.js"),
        )
        .replace(
            "{{website}}",
            include_str!("client_capabilities/website.js"),
        )
        .replace(
            "{{deadlines}}",
            include_str!("client_capabilities/deadlines.js"),
        )
        .replace("{{ceremony}}", &TestSite::Chat.ceremony())
        .replace("{{chatEnabled}}", &chat_enabled.to_string())
        .replace("{{issuer}}", issuer)
        .replace("{{widget}}", &widget_origin(resource));
    Some(json!({"contents":[{
        "uri": URI, "mimeType": MIME, "text": html,
        "_meta":{"ui":{
            "prefersBorder":true,
            "csp":{"connectDomains":[],"resourceDomains":[],"frameDomains":[],"baseUriDomains":[]}
        }}
    }]}))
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

#[cfg(feature = "approval-rehearsal")]
pub(crate) fn valid_tool_list(body: &[u8]) -> bool {
    serde_json::from_slice::<Request<List>>(body).is_ok()
}

pub(crate) fn response(
    route: &Value,
    body: &[u8],
    version: Option<&str>,
    issuer: &str,
    resource: &str,
    chat_enabled: bool,
    #[cfg(feature = "approval-rehearsal")] review: Option<(
        &crate::http::send_review::ReviewSite,
        &str,
    )>,
) -> Option<Vec<u8>> {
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
                    "The card does not send the result to the assistant. Ask the user to read the card’s headline and check the rows for any blockers. No passkey was requested. The user can try a fictional approval on the card or follow its link to the browser test. Never ask for test details in chat. If the card or buttons are missing, open /authorize?view=passkey-test on the usual Ponsonby sign-in site in a regular browser. Never infer approval or ask for credential details."
                }]}),
            )
        }
        "resources/list" => {
            let request: Request<List> = serde_json::from_slice(body).ok()?;
            let resources = vec![json!({
                "name":"Chat compatibility", "uri":URI, "mimeType":MIME
            })];
            #[cfg(feature = "approval-rehearsal")]
            let resources = {
                let mut resources = resources;
                if let Some((_, review_uri)) = review {
                    resources.push(json!({"name":"Send review","uri":review_uri,"mimeType":MIME}));
                }
                resources
            };
            (request.id, json!({"resources": resources}))
        }
        "resources/templates/list" => {
            let request: Request<List> = serde_json::from_slice(body).ok()?;
            (request.id, json!({"resourceTemplates":[]}))
        }
        "resources/read" => {
            let request: Request<Read> = serde_json::from_slice(body).ok()?;
            let uri = &request.params.uri;
            let content = if uri == URI {
                card(issuer, resource, chat_enabled)?
            } else {
                #[cfg(feature = "approval-rehearsal")]
                {
                    let (site, allowed_uri) = review?;
                    if uri != allowed_uri {
                        return None;
                    }
                    site.resource(uri)?
                }
                #[cfg(not(feature = "approval-rehearsal"))]
                return None;
            };
            (request.id, content)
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
