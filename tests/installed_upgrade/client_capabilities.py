# SPDX-License-Identifier: AGPL-3.0-only
"""Check the installed MCP capabilities card at its HTTP and resource boundaries."""

from hashlib import sha256
from html.parser import HTMLParser
import json

from protocol import ISSUER, MAILCOW, RESOURCE, request, require

TOOL = "check_client_capabilities"
URI = "ui://ponsonby/client-capabilities-v7.html"
RETIRED_URIS = (
    "ui://ponsonby/client-capabilities-v1.html",
    "ui://ponsonby/client-capabilities-v2.html",
    "ui://ponsonby/client-capabilities-v3.html",
    "ui://ponsonby/client-capabilities-v4.html",
    "ui://ponsonby/client-capabilities-v5.html",
    "ui://ponsonby/client-capabilities-v6.html",
)
TEST_PAGE = "/authorize?view=passkey-test"
MIME = "text/html;profile=mcp-app"
SEND_TOOLS = ("request_send_draft", "decide_send_draft")
INITIALIZE = {
    "protocolVersion": "2025-11-25",
    "capabilities": {},
    "clientInfo": {"name": "fictional-card-test", "version": "1"},
}


def rpc_response(reader, token, payload, *, protocol_version="2025-11-25"):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
    }
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    return request(reader.mcp, "POST", "/mcp", headers=headers, body=payload)


def require_refusal(reader, token, payload, case, *, protocol_version="2025-11-25"):
    status, _, body = rpc_response(reader, token, payload, protocol_version=protocol_version)
    if status in {400, 401}:
        return
    require(status == 200, f"{case} returned unexpected HTTP {status}")
    envelope = json.loads(body)
    error = envelope.get("error")
    result = envelope.get("result", {})
    tool_error = result.get("isError") is True
    require(isinstance(error, dict) or tool_error, f"{case} did not refuse the request")
    require("contents" not in result, f"{case} returned resource contents")


def raw_call(method, params, *, request_id=7):
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})


def require_approved_session(reader, token, *, status):
    for method, params in (
        ("tools/call", {"name": TOOL}),
        ("resources/list", {}),
        ("resources/templates/list", {}),
        ("resources/read", {"uri": URI}),
    ):
        reader.rpc(token, method, params, status=status)


def require_no_disclosure(value, private):
    wire = json.dumps(value, ensure_ascii=False)
    require(not any(marker and marker in wire for marker in private),
            "capabilities response disclosed installation or mailbox data")


class CardControls(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.controls = []
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if attributes.get("id") in {"standalone", "website-details", "verify-website"}:
            self.controls.append((tag, attributes))


def require_website_controls(markup):
    controls = CardControls(markup).controls
    require(len(controls) == 3, "card did not expose the standalone link and private paste controls")
    by_id = {attributes["id"]: (tag, attributes) for tag, attributes in controls}
    require(set(by_id) == {"standalone", "website-details", "verify-website"},
            "card did not uniquely identify each website test control")
    tag, link = by_id["standalone"]
    require(tag == "a" and link.get("href") == ISSUER + TEST_PAGE and link.get("target") == "_blank"
            and set(link.get("rel", "").split()) == {"noopener", "noreferrer"},
            "card did not link safely to the configured issuer test page")
    require(by_id["website-details"][0] in {"input", "textarea"} and by_id["verify-website"][0] == "button",
            "website verification did not require a separate local paste and action")
    endpoint = sha256(RESOURCE.encode("utf-8")).hexdigest()[:32]
    require(f"https://mcp-endpoint-{endpoint}.web-sandbox.oaiusercontent.com" in markup,
            "card did not identify the sandbox for the installed MCP resource")


def check_card(reader, session, *, private=(), malformed=False):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    token = session.access
    private = (token, session.refresh, MAILCOW, RESOURCE, *private)

    initial = reader.rpc(token, "initialize", INITIALIZE)
    capabilities = initial.get("capabilities", {})
    require({"tools", "resources"} <= capabilities.keys(),
            "installed initialize did not advertise tools and resources")
    tools = reader.rpc(token, "tools/list")["tools"]
    matching = [tool for tool in tools if tool.get("name") == TOOL]
    require(len(matching) == 1, "installed discovery did not advertise exactly one capabilities check")
    metadata = matching[0]
    schema = metadata.get("inputSchema", {})
    require(schema.get("type") == "object" and schema.get("additionalProperties") is False and
            not schema.get("properties") and not schema.get("required"),
            "capabilities tool advertised input or an open argument object")
    annotations = metadata.get("annotations", {})
    expected = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    require(all(annotations.get(key) is value for key, value in expected.items()),
            "capabilities tool published the wrong effect annotations")
    meta = metadata.get("_meta", {})
    require(meta.get("ui", {}).get("resourceUri") == URI and meta.get("openai/outputTemplate") == URI,
            "capabilities tool metadata did not identify the same card for both hosts")

    listing = reader.rpc(token, "resources/list")["resources"]
    require(len(listing) == 1 and listing[0].get("uri") == URI and listing[0].get("mimeType") == MIME,
            "installed reader did not advertise exactly the agreed UI resource")
    templates = reader.rpc(token, "resources/templates/list")
    require(templates.get("resourceTemplates") == [],
            "installed reader exposed a dynamically supplied resource")
    contents = reader.rpc(token, "resources/read", {"uri": URI})["contents"]
    require(len(contents) == 1 and contents[0].get("uri") == URI and contents[0].get("mimeType") == MIME,
            "reading the advertised URI returned a different resource")
    card = contents[0]
    csp = card.get("_meta", {}).get("ui", {}).get("csp")
    require(isinstance(csp, dict) and all(
        not csp.get(directive) for directive in ("connectDomains", "resourceDomains", "frameDomains", "baseUriDomains")
    ), "card resource did not declare a network-denying CSP")
    markup = card.get("text", "")
    require(isinstance(markup, str) and "Can this chat use passkeys?" in markup,
            "the advertised resource did not contain the capabilities card")
    require_website_controls(markup)

    without_arguments = reader.rpc(token, "tools/call", {"name": TOOL})
    with_arguments = reader.rpc(token, "tools/call", {"name": TOOL, "arguments": {}})
    require(without_arguments == with_arguments and set(with_arguments) == {"content"},
            "the parameter-free check did not return the same static result")
    content = with_arguments["content"]
    require(isinstance(content, list) and len(content) == 1 and content[0].get("type") == "text" and
            set(content[0]) == {"type", "text"}, "the check returned more than one static instruction")
    instruction = content[0]["text"]
    require("The card does not send the result to the assistant." in instruction,
            "the check did not describe the limit on result sharing")
    require("Only the user can see the result." not in instruction,
            "the check promised exclusive visibility")
    require("No passkey was requested." in instruction, "the check did not describe its passive behavior")
    words = instruction.casefold()
    require("card" in words and "headline" in words and "rows" in words and TEST_PAGE in instruction,
            "the check did not give the card and relative walkthrough instructions")
    require_no_disclosure([initial, metadata, listing, templates, without_arguments], (*private, ISSUER))
    require_no_disclosure(contents, private)
    if malformed:
        require_malformed_requests_refused(reader, session)
        require_approved_session(reader, None, status=401)
        require_approved_session(reader, "fictional-invalid-access", status=401)
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "capabilities checks or resource access contacted a provider")
    return markup


def require_malformed_requests_refused(reader, session):
    for arguments in (None, [], 1, "fictional", {"permission": "fictional"}, {"uri": URI}):
        require_refusal(reader, session.access, raw_call("tools/call", {"name": TOOL, "arguments": arguments}),
                        "invalid capabilities arguments")
    require_refusal(reader, session.access, raw_call("tools/call", {
        "name": TOOL, "arguments": {"proof": "fictional-assistant-proof"},
    }), "assistant proof passed as an argument")
    require_refusal(reader, session.access, raw_call("tools/call", {
        "name": TOOL, "decision": "approve",
    }), "assistant decision passed as a tool parameter")
    duplicate = ('{"jsonrpc":"2.0","id":7,"method":"tools/call","params":'
                 '{"name":"check_client_capabilities","arguments":{},"arguments":{}}}')
    require_refusal(reader, session.access, duplicate, "duplicate MCP arguments")

    for uri in RETIRED_URIS:
        require_refusal(reader, session.access, raw_call("resources/read", {"uri": uri}),
                        f"retired capabilities URI {uri}")

    for method, params, case in (
        ("resources/read", {"uri": URI + "#extra"}, "different card URI"),
        ("resources/read", {"uri": "https://example.test/card"}, "external resource URI"),
        ("resources/list", {"cursor": "fictional"}, "resources cursor"),
        ("resources/templates/list", {"cursor": "fictional"}, "templates cursor"),
        ("tools/list", {"cursor": "fictional"}, "tools cursor"),
    ):
        require_refusal(reader, session.access, raw_call(method, params), case)
    require_refusal(reader, session.access, raw_call("tools/call", {"name": TOOL}, request_id=[]),
                    "invalid MCP request ID")
    require_refusal(reader, session.access, '{"jsonrpc":"1.0","id":7,"method":"resources/list"}',
                    "wrong JSON-RPC envelope")
    require_refusal(reader, session.access, raw_call("resources/list", {}), "wrong MCP protocol",
                    protocol_version="1900-01-01")


def require_hidden_send_tools(reader, session):
    start = len(reader.peers.events)
    connections = reader.peers.imap_connections
    tools = reader.rpc(session.access, "tools/list")["tools"]
    require(set(SEND_TOOLS).isdisjoint(tool.get("name") for tool in tools),
            "installed MCP offered a send tool without a passkey and sending binding")
    evidence = {
        "consent": True,
        "serverEvidence": "fictional-host-proof",
        "draftReference": "fictional-draft-reference",
        "approved": True,
        "decision": "approve",
        "credentialId": "ZmljdGlvbmFs",
        "signature": "ZmljdGlvbmFs",
        "message": {
            "from": "robin@example.invalid",
            "to": "sam@example.invalid",
            "subject": "Saturday at the marina",
            "body": "Meet me by the blue sailboat at ten.",
        },
    }
    for name in SEND_TOOLS:
        for arguments in ({}, evidence):
            status, _, _ = rpc_response(reader, session.access, raw_call(
                "tools/call", {"name": name, "arguments": arguments},
            ))
            require(status == 400, "installed send call without server pairing was not rejected")
    require(reader.peers.checked_events(start) == [] and reader.peers.imap_connections == connections,
            "a hidden send tool call reached a provider")
