// SPDX-License-Identifier: AGPL-3.0-only

use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const FIXTURE_LIMIT: Duration = Duration::from_secs(12);

pub(super) struct Relay(TcpListener);

impl Relay {
    pub(super) fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind HTTPS test relay");
        listener
            .set_nonblocking(true)
            .expect("enable bounded accepts");
        Self(listener)
    }

    pub(super) fn port(&self) -> u16 {
        self.0.local_addr().expect("relay address").port()
    }

    pub(super) fn serve(
        &self,
        script: impl FnOnce(TcpListener) + Send + 'static,
    ) -> JoinHandle<()> {
        let listener = self.0.try_clone().expect("clone HTTPS test listener");
        tokio::task::spawn_blocking(move || script(listener))
    }

    pub(super) async fn finish(&self, server: JoinHandle<()>) {
        bounded(server).await.expect("HTTPS relay script panicked");
        self.assert_no_connection();
    }

    pub(super) fn assert_no_connection(&self) {
        assert!(
            matches!(self.0.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "unexpected connection to the HTTPS relay"
        );
    }
}

pub(super) async fn bounded<T>(operation: impl Future<Output = T>) -> T {
    timeout(FIXTURE_LIMIT, operation)
        .await
        .expect("HTTPS exercise exceeded the test fixture deadline")
}

fn identity() -> &'static (Arc<ServerConfig>, RootCertStore) {
    static IDENTITY: OnceLock<(Arc<ServerConfig>, RootCertStore)> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let (server, roots, _, _) = super::tls::material();
        (server, roots)
    })
}

pub(super) fn roots() -> &'static RootCertStore {
    &identity().1
}

fn accept_tls(listener: &TcpListener) -> StreamOwned<ServerConnection, TcpStream> {
    let deadline = Instant::now() + FIXTURE_LIMIT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "expected one new HTTPS connection"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("relay accept failed: {error}"),
        }
    };
    socket
        .set_nonblocking(false)
        .expect("enable blocking TLS IO");
    socket
        .set_read_timeout(Some(FIXTURE_LIMIT))
        .expect("bound TLS reads");
    socket
        .set_write_timeout(Some(FIXTURE_LIMIT))
        .expect("bound TLS writes");
    let tls = ServerConnection::new(Arc::clone(&identity().0)).expect("initialize test TLS");
    StreamOwned::new(tls, socket)
}

pub(super) fn expect_tls_refusal(listener: &TcpListener, expected_server_name: &str) {
    let mut stream = accept_tls(listener);
    let outcome = stream.conn.complete_io(&mut stream.sock);
    assert_eq!(stream.conn.server_name(), Some(expected_server_name));
    let error = outcome.expect_err("the unverified TLS peer was accepted");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::InvalidData
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
        ),
        "the TLS peer did not signal refusal or close the connection"
    );
}

pub(super) struct Request {
    pub(super) method: String,
    pub(super) path: String,
    headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl Request {
    fn read(stream: &mut impl Read) -> Self {
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192, "request headers exceed fixture bound");
            stream
                .read_exact(&mut byte)
                .expect("read HTTP request headers");
            head.push(byte[0]);
        }
        let head = std::str::from_utf8(&head[..head.len() - 4]).expect("request headers are UTF-8");
        let mut lines = head.split("\r\n");
        let mut first = lines.next().expect("HTTP request line").split(' ');
        let method = first.next().expect("HTTP method").to_owned();
        let path = first.next().expect("HTTP path").to_owned();
        assert!(matches!(first.next(), Some("HTTP/1.0" | "HTTP/1.1")));
        assert_eq!(first.next(), None);
        let headers = lines
            .map(|line| {
                let (name, value) = line.split_once(':').expect("HTTP header");
                (name.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect();
        let mut request = Self {
            method,
            path,
            headers,
            body: Vec::new(),
        };
        assert_eq!(request.header("transfer-encoding"), None);
        if let Some(length) = request.header("content-length") {
            let length: usize = length.parse().expect("HTTP request content length");
            assert!(length <= 4096, "request body exceeds fixture bound");
            request.body.resize(length, 0);
            stream
                .read_exact(&mut request.body)
                .expect("read HTTP request body");
        }
        request
    }

    pub(super) fn header(&self, name: &str) -> Option<&str> {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str());
        let first = values.next();
        assert!(values.next().is_none(), "unexpected repeated {name} header");
        first
    }
}

pub(super) struct Exchange {
    stream: StreamOwned<ServerConnection, TcpStream>,
    pub(super) request: Request,
}

impl Exchange {
    pub(super) fn accept(listener: &TcpListener, expected_server_name: &str) -> Self {
        let mut stream = accept_tls(listener);
        let request = Request::read(&mut stream);
        assert_eq!(stream.conn.server_name(), Some(expected_server_name));
        Self { stream, request }
    }

    pub(super) fn write(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("write HTTPS response");
        self.stream.flush().expect("flush HTTPS response");
    }

    pub(super) fn reply(mut self, bytes: &[u8]) {
        self.write(bytes);
        self.stream.conn.send_close_notify();
        // The client can close as soon as it has read the response.
        let _ = self.stream.flush();
    }

    pub(super) fn expect_client_closed(&mut self) {
        let outcome = self.stream.read(&mut [0]);
        match outcome {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) => {}
            _ => panic!("client did not close the stalled HTTPS exchange"),
        }
    }
}
