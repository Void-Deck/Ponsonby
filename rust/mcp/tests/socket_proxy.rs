// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(unix)]

use std::fs::{self, DirBuilder};
use std::future::{Future, pending};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ponsonby_mcp::socket_proxy::serve;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout};

const IO_LIMIT: Duration = Duration::from_secs(8);
const NO_DIAL_WINDOW: Duration = Duration::from_millis(200);
const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct SocketDirectory(PathBuf);

impl SocketDirectory {
    fn create() -> Self {
        // Keep synthetic socket paths below the portable sun_path limit.
        let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/tmp/ponsonby-relay-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private socket fixture directory");
        Self(path)
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Relay {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<io::Result<()>>,
}

impl Relay {
    async fn start(path: &Path) -> Self {
        let listener = bounded("bind loopback", TcpListener::bind(LOOPBACK))
            .await
            .expect("TCP fixture");
        let address = listener.local_addr().expect("loopback address");
        let (stop, shutdown) = oneshot::channel();
        let path = path.to_owned();
        let task = tokio::spawn(async move {
            serve(listener, &path, async {
                let _ = shutdown.await;
            })
            .await
        });
        Self {
            address,
            stop: Some(stop),
            task,
        }
    }

    async fn connect(&self) -> TcpStream {
        bounded("connect to loopback", TcpStream::connect(self.address))
            .await
            .expect("connect TCP client")
    }

    async fn pair(&self, upstream: &UnixListener) -> (TcpStream, UnixStream) {
        let client = self.connect().await;
        let server = accept(upstream).await;
        (client, server)
    }

    async fn shutdown(mut self) {
        self.stop
            .take()
            .expect("one shutdown request")
            .send(())
            .expect("relay still serving");
        bounded("relay shutdown", &mut self.task)
            .await
            .expect("relay task")
            .expect("relay stopped cleanly");
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn bounded<T>(action: &str, future: impl Future<Output = T>) -> T {
    timeout(IO_LIMIT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting to {action}"))
}

async fn accept(listener: &UnixListener) -> UnixStream {
    bounded("accept upstream stream", listener.accept())
        .await
        .expect("accept Unix dial")
        .0
}

async fn no_dial(listener: &UnixListener) {
    assert!(
        timeout(NO_DIAL_WINDOW, listener.accept()).await.is_err(),
        "an unexpected connection reached a Unix listener"
    );
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    bounded("send fixture data", stream.write_all(bytes))
        .await
        .expect("write complete fixture");
}

async fn receive(stream: &mut (impl AsyncRead + Unpin), bytes: &[u8]) {
    let mut actual = vec![0; bytes.len()];
    bounded("read fixture data", stream.read_exact(&mut actual))
        .await
        .expect("read complete fixture");
    assert!(actual == bytes, "relay changed the fixture data");
}

async fn half_close(stream: &mut (impl AsyncWrite + Unpin)) {
    bounded("half-close writer", stream.shutdown())
        .await
        .expect("close write direction");
}

async fn expect_eof(stream: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0];
    let count = bounded("read the peer's write EOF", stream.read(&mut byte))
        .await
        .expect("clean EOF");
    assert_eq!(count, 0);
}

async fn expect_disconnect(stream: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0];
    let result = bounded("observe connection close", stream.read(&mut byte)).await;
    assert_disconnected(result);
}

fn assert_disconnected(result: io::Result<usize>) {
    match result {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected disconnection, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_a_relative_target_before_serving() {
    let listener = bounded("bind loopback", TcpListener::bind(LOOPBACK))
        .await
        .expect("TCP fixture");
    let result = bounded(
        "reject a relative path",
        serve(listener, Path::new("relative.sock"), pending::<()>()),
    )
    .await;
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn routes_opaque_bytes_to_one_socket_and_preserves_both_half_closes() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let decoy_path = directory.socket("other.sock");
    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let decoy = UnixListener::bind(&decoy_path).expect("bind decoy socket");
    let relay = Relay::start(&path).await;
    no_dial(&upstream).await;

    let (mut client, mut server) = relay.pair(&upstream).await;
    let request = format!(
        "\0\u{80}CONNECT {0} HTTP/1.1\r\nHost: other.invalid\r\n\r\n",
        decoy_path.display()
    );
    send(&mut client, request.as_bytes()).await;
    half_close(&mut client).await;
    receive(&mut server, request.as_bytes()).await;
    expect_eof(&mut server).await;
    send(&mut server, b"still writable\xff\0").await;
    half_close(&mut server).await;
    receive(&mut client, b"still writable\xff\0").await;
    expect_eof(&mut client).await;

    let (mut client, mut server) = relay.pair(&upstream).await;
    send(&mut server, b"upstream closed first\0").await;
    half_close(&mut server).await;
    receive(&mut client, b"upstream closed first\0").await;
    expect_eof(&mut client).await;
    send(&mut client, b"client can still send\xff").await;
    half_close(&mut client).await;
    receive(&mut server, b"client can still send\xff").await;
    expect_eof(&mut server).await;

    no_dial(&decoy).await;
    relay.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn forwards_large_concurrent_streams_without_waiting_for_peer_eof() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let relay = Relay::start(&path).await;
    let (client, server) = relay.pair(&upstream).await;
    let (mut client_reader, mut client_writer) = client.into_split();
    let (mut server_reader, mut server_writer) = server.into_split();
    let request = vec![0xFE_u8; 1024 * 1024];
    let response = vec![0x03_u8; 1024 * 1024];

    tokio::join!(
        send(&mut client_writer, &request),
        send(&mut server_writer, &response),
        receive(&mut client_reader, &response),
        receive(&mut server_reader, &request),
    );
    relay.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn dial_failure_leaves_other_pairs_and_the_listener_available() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let relay = Relay::start(&path).await;
    let mut missing = relay.connect().await;
    expect_disconnect(&mut missing).await;

    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let (mut client, mut server) = relay.pair(&upstream).await;
    send(&mut client, b"first pair").await;
    receive(&mut server, b"first pair").await;

    fs::remove_file(&path).expect("simulate disappearance of the listening socket");
    let mut failed = relay.connect().await;
    expect_disconnect(&mut failed).await;
    send(&mut server, b"old pair survives").await;
    receive(&mut client, b"old pair survives").await;

    let reopened = UnixListener::bind(&path).expect("restore configured socket");
    let (mut client, mut server) = relay.pair(&reopened).await;
    send(&mut client, b"new pair").await;
    receive(&mut server, b"new pair").await;
    relay.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn refuses_the_129th_pair_without_dialing_and_reuses_a_freed_slot() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let relay = Relay::start(&path).await;
    let mut active = bounded("open 128 simultaneous pairs", async {
        let mut active = Vec::new();
        for _ in 0..128 {
            active.push(relay.pair(&upstream).await);
        }
        active
    })
    .await;

    let other_path = directory.socket("independent.sock");
    let other_upstream = UnixListener::bind(&other_path).expect("bind independent socket");
    let other_relay = Relay::start(&other_path).await;
    let (mut other_client, mut other_server) = other_relay.pair(&other_upstream).await;
    send(&mut other_client, b"per-listener capacity").await;
    receive(&mut other_server, b"per-listener capacity").await;

    let mut refused = relay.connect().await;
    expect_disconnect(&mut refused).await;
    no_dial(&upstream).await;

    drop(active.pop().expect("one open pair"));
    let (mut client, mut server) = bounded("reuse a released relay slot", async {
        loop {
            let mut client = relay.connect().await;
            tokio::select! {
                upstream = upstream.accept() => {
                    break (client, upstream.expect("new Unix dial").0);
                }
                result = client.read_u8() => {
                    assert!(result.is_err(), "refusal must not return data");
                }
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    send(&mut client, b"slot reused").await;
    receive(&mut server, b"slot reused").await;

    other_relay.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn measures_inactivity_and_keeps_one_way_active_pairs_past_the_idle_limit() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let relay = Relay::start(&path).await;
    let (mut idle_client, mut idle_server) = relay.pair(&upstream).await;
    let (mut sending_client, mut receiving_server) = relay.pair(&upstream).await;
    let (mut receiving_client, mut sending_server) = relay.pair(&upstream).await;
    send(&mut idle_client, b"start inactivity after this byte").await;
    receive(&mut idle_server, b"start inactivity after this byte").await;
    let start = Instant::now();

    let idle = async {
        let mut byte = [0];
        let result = timeout(Duration::from_secs(37), idle_client.read(&mut byte))
            .await
            .expect("inactive pair must close near 30 seconds");
        assert_disconnected(result);
        assert!(
            start.elapsed() >= Duration::from_secs(29),
            "idle pair closed too early"
        );
        expect_disconnect(&mut idle_server).await;
    };
    let active = async {
        for step in 1..=7 {
            sleep_until(start + Duration::from_secs(step * 5)).await;
            send(&mut sending_client, b"client remains active").await;
            receive(&mut receiving_server, b"client remains active").await;
            send(&mut sending_server, b"upstream remains active").await;
            receive(&mut receiving_client, b"upstream remains active").await;
        }
    };
    timeout(Duration::from_secs(42), async {
        tokio::join!(idle, active);
    })
    .await
    .expect("finish inactivity observations");
    relay.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_closes_idle_peers_and_leaves_the_upstream_socket_usable() {
    let directory = SocketDirectory::create();
    let path = directory.socket("main.sock");
    let upstream = UnixListener::bind(&path).expect("bind configured socket");
    let relay = Relay::start(&path).await;
    let address = relay.address;
    let (mut first_client, mut first_server) = relay.pair(&upstream).await;
    let (mut second_client, mut second_server) = relay.pair(&upstream).await;

    relay.shutdown().await;
    tokio::join!(
        expect_disconnect(&mut first_client),
        expect_disconnect(&mut first_server),
        expect_disconnect(&mut second_client),
        expect_disconnect(&mut second_server),
    );
    assert!(
        bounded("check closed listener", TcpStream::connect(address))
            .await
            .is_err()
    );

    let mut direct = bounded("dial intact Unix socket", UnixStream::connect(&path))
        .await
        .expect("relay must leave the upstream socket available");
    let mut server = accept(&upstream).await;
    send(&mut direct, b"socket still usable").await;
    receive(&mut server, b"socket still usable").await;
}
