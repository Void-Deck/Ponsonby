// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
const PEER_LIMIT: Duration = Duration::from_secs(2);
const REQUEST_LIMIT: usize = 4_096;

pub(super) enum Endpoint<'a> {
    Proxy,
    Unix(&'a Path),
}

pub(super) enum Reply {
    Complete(Vec<u8>),
    Drip(Vec<u8>),
}

#[derive(Default)]
struct Transcript {
    requests: Mutex<Vec<RequestObservation>>,
    progress_chunks: AtomicUsize,
}

struct RequestObservation {
    has_expected_target: bool,
    has_expected_host: bool,
    has_no_credentials: bool,
    has_no_body: bool,
}

impl RequestObservation {
    fn from_request(request: &[u8], header_end: usize) -> Self {
        // A byte outside ASCII cannot become a matching HTTP syntax character.
        let header = String::from_utf8_lossy(&request[..header_end]);
        let mut lines = header.split("\r\n");
        let mut request_words = lines.next().unwrap_or_default().split(' ');
        let has_expected_target =
            request_words.next() == Some("GET") && request_words.next() == Some(METADATA_PATH);
        let headers: Vec<_> = lines.filter_map(|line| line.split_once(':')).collect();
        let values = |name: &'static str| {
            headers.iter().filter_map(move |(key, value)| {
                key.eq_ignore_ascii_case(name).then_some(value.trim())
            })
        };
        let mut hosts = values("host");
        let has_expected_host = hosts.next() == Some("localhost") && hosts.next().is_none();
        let has_no_credentials = ["authorization", "proxy-authorization", "cookie"]
            .into_iter()
            .all(|name| values(name).next().is_none());
        let has_no_body = request.len() == header_end + 4
            && values("transfer-encoding").next().is_none()
            && values("content-length").all(|size| size == "0");

        Self {
            has_expected_target,
            has_expected_host,
            has_no_credentials,
            has_no_body,
        }
    }

    fn assert_anonymous(&self, label: &str, index: usize) {
        assert!(
            self.has_expected_target,
            "{label}, request {index}: expected an anonymous GET to the exact metadata path"
        );
        assert!(
            self.has_expected_host,
            "{label}, request {index}: expected the single Host header localhost"
        );
        assert!(
            self.has_no_credentials,
            "{label}, request {index}: authorization and cookies must be absent"
        );
        assert!(
            self.has_no_body,
            "{label}, request {index}: request body must be absent"
        );
    }
}

trait RequestStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> RequestStream for T {}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    async fn accept(&self) -> io::Result<Box<dyn RequestStream>> {
        match self {
            Self::Tcp(listener) => Ok(Box::new(listener.accept().await?.0)),
            Self::Unix(listener) => Ok(Box::new(listener.accept().await?.0)),
        }
    }

    async fn serve(
        self,
        mut stop: oneshot::Receiver<()>,
        transcript: Arc<Transcript>,
        replies: Arc<[Reply]>,
    ) {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(joined) = connections.join_next() => {
                    joined.expect("synthetic peer connection task");
                }
                connection = self.accept() => {
                    let stream = connection.expect("accept the synthetic peer connection");
                    connections.spawn(reply(stream, Arc::clone(&transcript), Arc::clone(&replies)));
                }
            }
        }
        connections.shutdown().await;
    }
}

async fn reply(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    transcript: Arc<Transcript>,
    replies: Arc<[Reply]>,
) {
    let mut request = Vec::new();
    let mut buffer = [0; REQUEST_LIMIT];
    let header_end = loop {
        let Ok(length) = stream.read(&mut buffer).await else {
            return;
        };
        if length == 0 || request.len() + length > REQUEST_LIMIT {
            return;
        }
        request.extend_from_slice(&buffer[..length]);
        if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };

    let index = {
        let mut requests = transcript
            .requests
            .lock()
            .expect("record the synthetic request");
        let index = requests.len();
        requests.push(RequestObservation::from_request(&request, header_end));
        index
    };
    match replies.get(index) {
        Some(Reply::Complete(wire)) => {
            let _ = stream.write_all(wire).await;
            let _ = stream.shutdown().await;
        }
        Some(Reply::Drip(initial)) => {
            if stream.write_all(initial).await.is_err() {
                return;
            }
            loop {
                sleep(Duration::from_millis(250)).await;
                // Whitespace keeps the JSON valid while HTTP framing remains incomplete.
                if stream.write_all(b"1\r\n \r\n").await.is_err() {
                    return;
                }
                transcript.progress_chunks.fetch_add(1, Ordering::Relaxed);
            }
        }
        None => {}
    }
}

pub(super) struct Peer {
    transcript: Arc<Transcript>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    socket_path: Option<PathBuf>,
}

impl Peer {
    pub(super) async fn start(endpoint: Endpoint<'_>, replies: Vec<Reply>) -> Self {
        let (listener, socket_path) = match endpoint {
            Endpoint::Proxy => {
                let listener = timeout(PEER_LIMIT, TcpListener::bind((Ipv4Addr::LOCALHOST, 8080)))
                    .await
                    .expect("synthetic peer startup exceeded 2 seconds")
                    .expect("the suite requires exclusive access to IPv4 loopback port 8080");
                (Listener::Tcp(listener), None)
            }
            Endpoint::Unix(path) => {
                let listener = UnixListener::bind(path).expect("bind the private Unix test socket");
                (Listener::Unix(listener), Some(path.to_path_buf()))
            }
        };
        let transcript = Arc::new(Transcript::default());
        let (stop, stopping) = oneshot::channel();
        let task = tokio::spawn(listener.serve(stopping, Arc::clone(&transcript), replies.into()));
        Self {
            transcript,
            stop: Some(stop),
            task,
            socket_path,
        }
    }

    pub(super) fn assert_anonymous_requests(&self, label: &str, count: usize) {
        let requests = self
            .transcript
            .requests
            .lock()
            .expect("read the synthetic requests");
        assert_eq!(
            requests.len(),
            count,
            "{label}: unexpected number of requests"
        );
        for (index, request) in requests.iter().enumerate() {
            request.assert_anonymous(label, index + 1);
        }
    }

    pub(super) fn progress_chunks(&self) -> usize {
        self.transcript.progress_chunks.load(Ordering::Relaxed)
    }

    pub(super) async fn close(mut self) {
        self.stop
            .take()
            .expect("synthetic peer still has a shutdown sender")
            .send(())
            .expect("synthetic peer is still running");
        timeout(PEER_LIMIT, &mut self.task)
            .await
            .expect("synthetic peer cleanup exceeded 2 seconds")
            .expect("synthetic peer task");
        if let Some(path) = self.socket_path.take() {
            std::fs::remove_file(path).expect("remove the private Unix test socket");
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(path) = self.socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}
