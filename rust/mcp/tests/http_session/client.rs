// SPDX-License-Identifier: AGPL-3.0-only

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const IO_LIMIT: Duration = Duration::from_secs(5);
const RESPONSE_LIMIT: u64 = 65_536;

pub(super) struct Response {
    pub(super) status: u16,
    headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl Response {
    pub(super) fn headers<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_str()))
    }

    pub(super) fn header(&self, name: &str) -> Option<&str> {
        let mut values = self
            .headers
            .iter()
            .filter_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_str()));
        let first = values.next();
        assert!(values.next().is_none(), "repeated {name} header");
        first
    }

    pub(super) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("valid HTTP reply JSON")
    }

    pub(super) fn rpc_result(&self) -> Value {
        assert_eq!(self.status, 200);
        let envelope = self.json();
        assert_eq!(envelope["jsonrpc"], "2.0");
        assert_eq!(envelope["id"], 7);
        assert!(envelope.get("error").is_none());
        envelope.get("result").expect("MCP result").clone()
    }

    pub(super) fn tool_result(&self) -> Value {
        let result = self.rpc_result();
        assert!(result.get("structuredContent").is_none());
        let items = result["content"].as_array().expect("MCP result content");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["type"], "text");
        serde_json::from_str(items[0]["text"].as_str().expect("text result"))
            .expect("valid tool result JSON")
    }
}

pub(super) async fn send(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TcpStream {
    send_to_host(
        port,
        &format!("127.0.0.1:{port}"),
        method,
        path,
        headers,
        body,
    )
    .await
}

pub(super) async fn send_to_host(
    port: u16,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TcpStream {
    timeout(IO_LIMIT, async {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect to the loopback fixture");
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in headers {
            use std::fmt::Write as _;
            write!(request, "{name}: {value}\r\n").expect("format request header");
        }
        if method == "POST" {
            use std::fmt::Write as _;
            write!(request, "Content-Length: {}\r\n", body.len()).expect("format body length");
        } else {
            assert!(body.is_empty(), "GET must be bodyless");
        }
        request.push_str("\r\n");
        let mut request = request.into_bytes();
        request.extend_from_slice(body);
        socket
            .write_all(&request)
            .await
            .expect("write fixture request");
        socket
    })
    .await
    .expect("send fixture HTTP request within the I/O bound")
}

pub(super) async fn receive(socket: TcpStream) -> Response {
    let mut wire = Vec::new();
    let end = timeout(
        IO_LIMIT,
        socket.take(RESPONSE_LIMIT + 1).read_to_end(&mut wire),
    )
    .await
    .expect("receive fixture HTTP response within the I/O bound");
    let reset = match end {
        Ok(_) => false,
        Err(error) if error.kind() == ErrorKind::ConnectionReset => true,
        Err(error) => panic!("read fixture HTTP response: {:?}", error.kind()),
    };
    assert!(
        u64::try_from(wire.len()).unwrap() <= RESPONSE_LIMIT,
        "bounded fixture response"
    );
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(offset) = response.parse(&wire).expect("valid HTTP response")
    else {
        panic!(
            "incomplete HTTP response header (connection reset: {reset}, bytes: {})",
            wire.len(),
        );
    };
    let reply = Response {
        status: response.code.expect("HTTP status"),
        headers: response
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_owned(),
                    std::str::from_utf8(header.value)
                        .expect("HTTP header text")
                        .to_owned(),
                )
            })
            .collect(),
        body: wire[offset..].to_vec(),
    };
    if let Some(length) = reply.header("content-length") {
        assert_eq!(
            reply.body.len(),
            length.parse::<usize>().expect("HTTP response length"),
            "incomplete HTTP {} response body (connection reset: {reset})",
            reply.status,
        );
    } else {
        // An early denial can close with unread request bytes. The reset may
        // follow a complete response, but cannot delimit an unframed body.
        assert!(
            !reset,
            "HTTP {} response reset without a body length",
            reply.status
        );
    }
    reply
}

pub(super) async fn rpc(
    port: u16,
    bearer: Option<&str>,
    method: &str,
    params: Option<Value>,
) -> TcpStream {
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", "2025-11-25"),
    ];
    if let Some(value) = bearer {
        headers.push(("Authorization", value));
    }
    let mut body = json!({"jsonrpc": "2.0", "id": 7, "method": method});
    if let Some(params) = params {
        body["params"] = params;
    }
    send(
        port,
        "POST",
        "/mcp",
        &headers,
        &body.to_string().into_bytes(),
    )
    .await
}

pub(super) async fn call(port: u16, bearer: &str, name: &str, arguments: Value) -> TcpStream {
    let params = json!({"name": name, "arguments": arguments});
    rpc(port, Some(bearer), "tools/call", Some(params)).await
}

pub(super) async fn discover(port: u16, bearer: &str) -> Vec<Value> {
    receive(rpc(port, Some(bearer), "tools/list", None).await)
        .await
        .rpc_result()["tools"]
        .as_array()
        .expect("MCP tool list")
        .clone()
}

pub(super) const CLIENT_CAPABILITIES: &str = "check_client_capabilities";

#[track_caller]
pub(super) fn assert_tool_catalog(tools: &[Value], permission_tools: &[&str]) {
    let mut expected = permission_tools.to_vec();
    expected.push(CLIENT_CAPABILITIES);
    expected.sort_unstable();
    assert_eq!(tool_names(tools), expected);
}

pub(super) fn tool_names(tools: &[Value]) -> Vec<&str> {
    let mut names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    names.sort_unstable();
    names
}
