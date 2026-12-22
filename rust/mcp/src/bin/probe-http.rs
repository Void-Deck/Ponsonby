// SPDX-License-Identifier: AGPL-3.0-only

//! Check a staged HTTP route without credentials or diagnostic payloads.

use std::{
    env,
    fs::File,
    io::{self, Write},
    net::Ipv4Addr,
    os::fd::AsFd,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    client::conn::http1,
    header::{CONNECTION, CONTENT_ENCODING, CONTENT_TYPE, HOST, TRANSFER_ENCODING},
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
    runtime::Builder,
    time::timeout,
};

use ponsonby_mcp::response_framing::CheckedResponse;
use serde::{Deserialize, Serialize};
use url::Url;

enum Route {
    Identity,
    Mcp,
    SignIn,
}

enum Endpoint {
    Socket(PathBuf),
    Proxy,
}

// Keep readiness silent. Only the private installer command may return the
// two public identifiers. Never forward the provider's document or errors.
enum Evidence {
    Healthy,
    Identity(RouteIdentity),
}

#[derive(Deserialize, Serialize)]
struct RouteIdentity {
    resource: String,
    authorization_servers: [String; 1],
}

impl RouteIdentity {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut json = serde_json::Deserializer::from_str(str::from_utf8(bytes).ok()?);
        let identity: Self = ponsonby_mcp::named_fields(&mut json).ok()?;
        json.end().ok()?;
        let [issuer] = &identity.authorization_servers;
        let resource = direct_url(&identity.resource)?;
        let authority = direct_url(issuer)?;
        if resource.as_str() != identity.resource
            || resource.path() != "/mcp"
            || authority.origin().ascii_serialization() != *issuer
            || resource.origin() == authority.origin()
        {
            return None;
        }
        Some(identity)
    }
}

fn direct_url(value: &str) -> Option<Url> {
    if value.len() > 1024 || !value.is_ascii() {
        return None;
    }
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0))
    .then_some(url)
}

async fn read_identity(response: Response<Incoming>) -> Option<Evidence> {
    const LIMIT: usize = 8192;
    let headers = response.headers();
    if headers.get_all(CONTENT_TYPE).iter().count() != 1 || headers.contains_key(CONTENT_ENCODING) {
        return None;
    }
    if let Some(coding) = headers.get(TRANSFER_ENCODING)
        && !coding.as_bytes().eq_ignore_ascii_case(b"chunked")
    {
        return None;
    }
    let media = headers
        .get(CONTENT_TYPE)?
        .to_str()
        .ok()?
        .parse::<mime::Mime>()
        .ok()?;
    if media.essence_str() != "application/json"
        || media.params().count() > 1
        || !media
            .params()
            .all(|(key, value)| key == mime::CHARSET && value == mime::UTF_8)
    {
        return None;
    }
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        let bytes = frame.ok()?.into_data().ok()?;
        if bytes.len() > LIMIT - data.len() {
            return None;
        }
        data.extend_from_slice(&bytes);
    }
    RouteIdentity::parse(&data).map(Evidence::Identity)
}

async fn probe(endpoint: Endpoint, route: Route) -> Option<Evidence> {
    match endpoint {
        Endpoint::Socket(path) => check(UnixStream::connect(path).await.ok()?, route).await,
        Endpoint::Proxy => {
            check(
                TcpStream::connect((Ipv4Addr::LOCALHOST, 8080)).await.ok()?,
                route,
            )
            .await
        }
    }
}

async fn check(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    route: Route,
) -> Option<Evidence> {
    match route {
        Route::Identity => request(CheckedResponse::new(stream), route).await,
        Route::Mcp | Route::SignIn => request(stream, route).await,
    }
}

async fn request(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    route: Route,
) -> Option<Evidence> {
    let (method, path, status) = match route {
        Route::Identity => (
            Method::GET,
            "/.well-known/oauth-protected-resource",
            StatusCode::OK,
        ),
        Route::Mcp => (Method::GET, "/healthz", StatusCode::OK),
        Route::SignIn => (Method::POST, "/revoke", StatusCode::UNAUTHORIZED),
    };
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(8192)
        .handshake(TokioIo::new(stream))
        .await
        .ok()?;
    let worker = tokio::spawn(connection);
    let result = async {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost")
            .header(CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .ok()?;
        let response = sender.send_request(request).await.ok()?;
        if response.status() != status {
            return None;
        }
        let mut expected: &[u8] = match route {
            Route::Identity => return read_identity(response).await,
            Route::Mcp => br#"{"status":"ok"}"#,
            Route::SignIn => br#"{"error":"invalid_client"}"#,
        };
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let bytes = frame.ok()?.into_data().ok()?;
            expected = expected.strip_prefix(bytes.as_ref())?;
        }
        expected.is_empty().then_some(Evidence::Healthy)
    }
    .await;
    worker.abort();
    result
}

fn run() -> Option<()> {
    let mut args = env::args_os().skip(1);
    let route = match args.next()?.to_str()? {
        "identity" => Route::Identity,
        "mcp" => Route::Mcp,
        "sign-in" => Route::SignIn,
        _ => return None,
    };
    let endpoint = match args.next()?.to_str()? {
        "--socket" => {
            let path = PathBuf::from(args.next()?);
            if !path.is_absolute() || path.as_os_str().len() > 100 {
                return None;
            }
            Endpoint::Socket(path)
        }
        "--proxy" => Endpoint::Proxy,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let runtime = Builder::new_current_thread().enable_all().build().ok()?;
    let result = runtime.block_on(async {
        timeout(Duration::from_secs(2), async {
            match probe(endpoint, route).await? {
                Evidence::Healthy => Some(()),
                Evidence::Identity(identity) => {
                    let bytes = serde_json::to_vec(&identity).ok()?;
                    let descriptor = io::stdout().as_fd().try_clone_to_owned().ok()?;
                    tokio::task::spawn_blocking(move || File::from(descriptor).write_all(&bytes))
                        .await
                        .ok()?
                        .ok()
                }
            }
        })
        .await
        .ok()?
    });
    // A stalled output consumer must not extend the probe deadline.
    runtime.shutdown_background();
    result
}

fn main() -> ExitCode {
    match run() {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}
