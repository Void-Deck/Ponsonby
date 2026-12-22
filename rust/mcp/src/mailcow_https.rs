// SPDX-License-Identifier: AGPL-3.0-only

//! One HTTPS request through the loopback forward. The enrolled DNS name
//! authenticates the server even though the TCP peer is always local.

use std::{net::Ipv4Addr, sync::Arc};

use http_body_util::Full;
use hyper::{Request, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::request_budget;

pub(crate) type Enqueue<'a> = Box<dyn FnOnce() -> Option<()> + 'a>;

pub(crate) enum Exchange {
    Read(Request<Full<Bytes>>),
    Write(Request<Full<Bytes>>),
}

pub(crate) struct Origin<'a> {
    authority: &'a str,
    host: &'a str,
}

impl<'a> Origin<'a> {
    pub(crate) fn parse(origin: &'a str) -> Option<Self> {
        let authority = origin.strip_prefix("https://")?;
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if let Some(port) = port {
            let number = port.parse::<u16>().ok()?;
            if matches!(number, 0 | 443) || number.to_string() != port {
                return None;
            }
        }
        if host.ends_with('.')
            || host.bytes().any(|c| c.is_ascii_uppercase() || c == b'_')
            || !matches!(
                rustls::pki_types::ServerName::try_from(host),
                Ok(rustls::pki_types::ServerName::DnsName(_))
            )
        {
            return None;
        }
        Some(Self { authority, host })
    }

    /// Authenticate the enrolled Mailcow origin on the supplied private
    /// transport. The upgrade probe stops here, before any HTTP traffic.
    pub(crate) async fn authenticate<IO>(
        &self,
        transport: IO,
        roots: &RootCertStore,
    ) -> Option<tokio_rustls::client::TlsStream<IO>>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // Pin the same TLS provider as IMAPS. Ring lacks post-quantum groups.
        #[expect(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let server = ServerName::try_from(self.host).ok()?.to_owned();
        TlsConnector::from(Arc::new(config))
            .connect(server, transport)
            .await
            .ok()
    }

    /// The operation owner bounds the entire exchange, decides whether it
    /// may still send, and validates the provider-specific response.
    pub(crate) async fn exchange<
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        T,
        F: Future<Output = Option<T>>,
    >(
        &self,
        port: u16,
        roots: &RootCertStore,
        wrap: impl FnOnce(tokio_rustls::client::TlsStream<TcpStream>) -> IO,
        exchange: Exchange,
        dispatch: impl FnOnce(Enqueue<'_>) -> Option<()>,
        consume: impl FnOnce(hyper::Response<hyper::body::Incoming>) -> F,
    ) -> Option<T> {
        let (mut request, admissible) = match exchange {
            Exchange::Read(request) => {
                (request, request_budget::may_check_authority as fn() -> bool)
            }
            Exchange::Write(request) => {
                (request, request_budget::may_dispatch_write as fn() -> bool)
            }
        };
        if !admissible() {
            return None;
        }
        let (mut sender, connection) = request_budget::cancel_read(async {
            let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
            let tls = self.authenticate(tcp, roots).await?;
            http1::Builder::new()
                .max_headers(100)
                .max_buf_size(16384)
                .handshake(TokioIo::new(wrap(tls)))
                .await
                .ok()
        })
        .await??;

        let headers = request.headers_mut();
        headers.insert(header::HOST, self.authority.parse().ok()?);
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
        headers.insert(
            header::ACCEPT_ENCODING,
            header::HeaderValue::from_static("identity"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-cache"),
        );
        // Keep the driver in the same future through body collection.
        let receive = async move {
            // Hyper enqueues synchronously in send_request. Give the caller a
            // single use of that enqueue while its authorization locks are held.
            // Only wait for network progress after those locks are released.
            let mut pending = None;
            if !admissible() {
                return None;
            }
            dispatch(Box::new(|| {
                if !admissible() {
                    return None;
                }
                pending = Some(sender.send_request(request));
                Some(())
            }))?;
            consume(pending?.await.ok()?).await
        };
        tokio::pin!(receive);
        tokio::select! {
            data = &mut receive => data,
            closed = connection => { closed.ok()?; receive.await }
        }
    }
}
