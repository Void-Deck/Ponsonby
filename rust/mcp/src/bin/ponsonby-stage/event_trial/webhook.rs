// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Uri, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use ponsonby_mcp::http::trial_callback::{callback_target, signing_key};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(6);
const HTTPS_PORT: u16 = 443;

const MAX_CALLBACK_ADDRESSES: usize = 32;
const MAX_REQUEST_BODY: usize = 256 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;
const MAX_HTTP_BUFFER: usize = 16 * 1024;
const MAX_CHALLENGE_RESPONSE: usize = 4 * 1024;

type WebhookRequest = Request<Full<Bytes>>;

pub(super) struct Webhook {
    host: String,
    authority: header::HeaderValue,
    target: Uri,
    subscription: header::HeaderValue,
    signing_key: hmac::Key,
    tls: TlsConnector,
}

impl Webhook {
    pub(super) fn new(
        url: &str,
        secret: &str,
        subscription_id: &str,
        roots: Arc<RootCertStore>,
    ) -> Option<Self> {
        let (host, authority, target) = callback_target(url)?;
        if subscription_id.is_empty() {
            return None;
        }
        let key = signing_key(secret)?;
        // Pin the same TLS provider as the enrolled Mailcow connection.
        #[expect(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Self {
            host: host.to_owned(),
            authority: authority.parse().ok()?,
            target,
            subscription: subscription_id.parse().ok()?,
            signing_key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    pub(super) async fn verify(&self) -> bool {
        self.verify_with(async |request| self.post(request, ResponseBody::Challenge).await)
            .await
    }

    pub(super) async fn deliver(&self, receipt: &str) -> bool {
        self.deliver_with(receipt, async |request| {
            self.post(request, ResponseBody::Ignore).await.map(|_| ())
        })
        .await
    }

    /// The POST returns the bounded 2xx response bytes if the exchange succeeds.
    async fn verify_with(&self, post: impl AsyncFnOnce(WebhookRequest) -> Option<Vec<u8>>) -> bool {
        let exchange = async {
            let challenge = random_token()?;
            let message_id = format!("msg_verification_{}", random_token()?);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            let body = json!({"type": "verification", "challenge": challenge});
            let request = self.signed_request(&message_id, now.as_secs(), &body)?;
            let response = post(request).await?;
            let echo: ChallengeEcho = serde_json::from_slice(&response).ok()?;
            Some(bool::from(
                echo.challenge.as_bytes().ct_eq(challenge.as_bytes()),
            ))
        };
        matches!(timeout(CALLBACK_TIMEOUT, exchange).await, Ok(Some(true)))
    }

    /// The POST succeeds when the receiver returns a 2xx response.
    async fn deliver_with(
        &self,
        receipt: &str,
        post: impl AsyncFnOnce(WebhookRequest) -> Option<()>,
    ) -> bool {
        let exchange = async {
            if receipt.len() > MAX_REQUEST_BODY {
                return None;
            }
            let event_id = format!("evt_{}", random_token()?);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            let occurred_at = DateTime::<Utc>::from_timestamp(
                now.as_secs().try_into().ok()?,
                now.subsec_nanos(),
            )?;
            let body = json!({
                "eventId": event_id,
                "name": "ponsonby.test",
                "timestamp": occurred_at.to_rfc3339_opts(SecondsFormat::Millis, true),
                "data": {"receipt": receipt},
                "cursor": null,
            });
            let request = self.signed_request(&event_id, now.as_secs(), &body)?;
            post(request).await
        };
        matches!(timeout(CALLBACK_TIMEOUT, exchange).await, Ok(Some(())))
    }

    pub(super) async fn notify(&self, id: &str, body: &Value) -> Option<u16> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let request = self.signed_request(id, now, body)?;
        let bytes = timeout(CALLBACK_TIMEOUT, self.post(request, ResponseBody::Status))
            .await
            .ok()??;
        Some(u16::from_be_bytes(bytes.try_into().ok()?))
    }

    fn signed_request(&self, id: &str, timestamp: u64, body: &Value) -> Option<WebhookRequest> {
        let bytes = serde_json::to_vec(body).ok()?;
        if bytes.len() > MAX_REQUEST_BODY {
            return None;
        }
        let timestamp = timestamp.to_string();
        let mut signer = hmac::Context::with_key(&self.signing_key);
        signer.update(id.as_bytes());
        signer.update(b".");
        signer.update(timestamp.as_bytes());
        signer.update(b".");
        signer.update(&bytes);
        let signature = BASE64_STANDARD.encode(signer.sign());
        let mut signature: header::HeaderValue = format!("v1,{signature}").parse().ok()?;
        signature.set_sensitive(true);
        Request::post(self.target.clone())
            .header(header::HOST, self.authority.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT_ENCODING, "identity")
            .header("webhook-id", id)
            .header("webhook-timestamp", timestamp)
            .header("webhook-signature", signature)
            .header("x-mcp-subscription-id", self.subscription.clone())
            .body(Full::new(Bytes::from(bytes)))
            .ok()
    }

    async fn post(&self, request: WebhookRequest, response: ResponseBody) -> Option<Vec<u8>> {
        #[cfg(test)]
        if self.host == "delivery-fixture.chatgpt.com" {
            return post_http(super::handoff::connect(), request, response).await;
        }

        // An absolute DNS query avoids expanding the validated name with a search suffix.
        let dns_name = format!("{}.", self.host);
        let addresses: Vec<_> = lookup_host((dns_name.as_str(), HTTPS_PORT))
            .await
            .ok()?
            .take(MAX_CALLBACK_ADDRESSES + 1)
            .map(|address| SocketAddr::new(address.ip().to_canonical(), HTTPS_PORT))
            .collect();
        if addresses.is_empty() || addresses.len() > MAX_CALLBACK_ADDRESSES {
            return None;
        }
        if addresses.iter().any(|address| !is_public_ip(address.ip())) {
            return None;
        }

        // Only the numeric addresses from this lookup can reach the dialer.
        let tcp = TcpStream::connect(addresses.as_slice()).await.ok()?;
        let server = ServerName::try_from(self.host.clone()).ok()?;
        let tls = self.tls.connect(server, tcp).await.ok()?;
        post_http(tls, request, response).await
    }
}

#[derive(Deserialize)]
struct ChallengeEcho {
    challenge: String,
}

enum ResponseBody {
    Challenge,
    Ignore,
    Status,
}

/// Drive one request to completion on the authenticated connection, with no
/// detached driver left running if the operation is canceled.
async fn post_http(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: WebhookRequest,
    body: ResponseBody,
) -> Option<Vec<u8>> {
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(MAX_RESPONSE_HEADERS)
        .max_buf_size(MAX_HTTP_BUFFER)
        .handshake(TokioIo::new(stream))
        .await
        .ok()?;

    let receive = async {
        let response = sender.send_request(request).await.ok()?;
        if matches!(body, ResponseBody::Status) {
            return Some(response.status().as_u16().to_be_bytes().to_vec());
        }
        if !response.status().is_success() {
            return None;
        }
        match body {
            ResponseBody::Challenge => {
                let body = Limited::new(response.into_body(), MAX_CHALLENGE_RESPONSE);
                Some(body.collect().await.ok()?.to_bytes().to_vec())
            }
            ResponseBody::Ignore | ResponseBody::Status => Some(Vec::new()),
        }
    };
    tokio::pin!(receive);
    tokio::select! {
        data = &mut receive => data,
        closed = connection => { closed.ok()?; receive.await }
    }
}

fn random_token() -> Option<String> {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(address) => {
            const NON_PUBLIC: [(Ipv4Addr, u32); 14] = [
                (Ipv4Addr::new(0, 0, 0, 0), 8),
                (Ipv4Addr::new(10, 0, 0, 0), 8),
                (Ipv4Addr::new(100, 64, 0, 0), 10),
                (Ipv4Addr::new(127, 0, 0, 0), 8),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(172, 16, 0, 0), 12),
                (Ipv4Addr::new(192, 0, 0, 0), 24),
                (Ipv4Addr::new(192, 0, 2, 0), 24),
                (Ipv4Addr::new(192, 88, 99, 0), 24),
                (Ipv4Addr::new(192, 168, 0, 0), 16),
                (Ipv4Addr::new(198, 18, 0, 0), 15),
                (Ipv4Addr::new(198, 51, 100, 0), 24),
                (Ipv4Addr::new(203, 0, 113, 0), 24),
                (Ipv4Addr::new(224, 0, 0, 0), 3),
            ];
            !NON_PUBLIC.iter().any(|(network, prefix)| {
                let shift = Ipv4Addr::BITS - prefix;
                address.to_bits() >> shift == network.to_bits() >> shift
            })
        }
        IpAddr::V6(address) => {
            // Globally scoped unicast only, excluding protocol assignments,
            // documentation ranges and 6to4.
            const NON_PUBLIC: [(Ipv6Addr, u32); 4] = [
                (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
                (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
                (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
            ];
            address.segments()[0] & 0xe000 == 0x2000
                && !NON_PUBLIC.iter().any(|(network, prefix)| {
                    let shift = Ipv6Addr::BITS - prefix;
                    address.to_bits() >> shift == network.to_bits() >> shift
                })
        }
    }
}

#[cfg(test)]
mod tests;
