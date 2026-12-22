// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, DirBuilder};
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};

use super::{Incoming, Peer, serve_incoming};

const TEST_LIMIT: Duration = Duration::from_secs(8);
static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

struct SocketDirectory(PathBuf);

impl SocketDirectory {
    fn create() -> Self {
        // Keep the synthetic Unix socket below the platform socket path limit.
        let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = PathBuf::from(format!(
            "/tmp/ponsonby-accept-{}-{serial}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .expect("create socket fixture directory");
        Self(directory)
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ScriptedIncoming(Mutex<mpsc::UnboundedReceiver<io::Result<TcpStream>>>);

impl Incoming for ScriptedIncoming {
    async fn accept(&self) -> io::Result<TcpStream> {
        let result = self.0.lock().await.recv().await;
        match result {
            Some(result) => result,
            None => pending().await,
        }
    }
}

async fn next_pair(
    accepts: &mpsc::UnboundedSender<io::Result<TcpStream>>,
    tcp: &TcpListener,
    unix: &UnixListener,
) -> (TcpStream, UnixStream) {
    let address = tcp.local_addr().expect("fixture address");
    let (client, (accepted, _)) = tokio::try_join!(TcpStream::connect(address), tcp.accept())
        .expect("produce a real accepted TCP stream");
    assert!(
        accepts.send(Ok(accepted)).is_ok(),
        "relay is still accepting"
    );
    let (upstream, _) = unix
        .accept()
        .await
        .expect("relay dials the configured socket");
    (client, upstream)
}

async fn bind_tcp() -> TcpListener {
    TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind disposable loopback listener")
}

async fn check_exchange(client: &mut TcpStream, upstream: &mut UnixStream, request: u8) {
    client.write_u8(request).await.expect("write TCP marker");
    assert_eq!(upstream.read_u8().await.expect("read Unix marker"), request);
    upstream.write_u8(0xFE).await.expect("write Unix marker");
    assert_eq!(client.read_u8().await.expect("read TCP marker"), 0xFE);
}

async fn check_recoverable_accept_errors(codes: &[i32]) {
    timeout(TEST_LIMIT, async {
        let directory = SocketDirectory::create();
        let target = directory.0.join("upstream.sock");
        let tcp = bind_tcp().await;
        let unix = UnixListener::bind(&target).expect("bind disposable Unix listener");
        let (accepts, script) = mpsc::unbounded_channel();
        let (shutdown, stop) = oneshot::channel();
        let exercise = async {
            let (mut healthy_client, mut healthy_peer) = next_pair(&accepts, &tcp, &unix).await;
            check_exchange(&mut healthy_client, &mut healthy_peer, 0x11).await;
            for &errno in codes {
                assert!(
                    accepts
                        .send(Err(io::Error::from_raw_os_error(errno)))
                        .is_ok(),
                    "relay did not reach scripted accept error {errno}"
                );
                let (mut client, mut upstream) = next_pair(&accepts, &tcp, &unix).await;
                check_exchange(&mut client, &mut upstream, 0x22).await;
                check_exchange(&mut healthy_client, &mut healthy_peer, 0x33).await;
            }
            assert!(shutdown.send(()).is_ok(), "relay stopped before shutdown");
        };
        let proxy = serve_incoming(ScriptedIncoming(Mutex::new(script)), &target, async {
            let _ = stop.await;
        });
        let ((), result) = tokio::join!(exercise, proxy);
        result.expect("per-connection accept errors leave a functioning relay");
    })
    .await
    .expect("relay should accept a real pair after each transient error");
}

#[tokio::test(flavor = "current_thread")]
async fn unix_accept_disconnects_and_interruptions_are_recoverable() {
    check_recoverable_accept_errors(&[libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR]).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn linux_tcp_pending_network_errors_are_recoverable() {
    check_recoverable_accept_errors(&[
        libc::ENETDOWN,
        libc::EPROTO,
        libc::ENOPROTOOPT,
        libc::EHOSTDOWN,
        libc::ENONET,
        libc::EHOSTUNREACH,
        libc::EOPNOTSUPP,
        libc::ENETUNREACH,
    ])
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn descriptor_and_resource_errors_remain_fatal() {
    for errno in [
        libc::EBADF,
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOBUFS,
        libc::ENOMEM,
    ] {
        timeout(TEST_LIMIT, async {
            let directory = SocketDirectory::create();
            let target = directory.0.join("upstream.sock");
            let tcp = bind_tcp().await;
            let unix = UnixListener::bind(&target).expect("bind disposable Unix listener");
            let (accepts, script) = mpsc::unbounded_channel();
            let exercise = async {
                let (mut client, mut upstream) = next_pair(&accepts, &tcp, &unix).await;
                check_exchange(&mut client, &mut upstream, 0x44).await;
                assert!(
                    accepts
                        .send(Err(io::Error::from_raw_os_error(errno)))
                        .is_ok(),
                    "relay stopped before the fatal accept"
                );
                (client, upstream)
            };
            let proxy = serve_incoming(
                ScriptedIncoming(Mutex::new(script)),
                &target,
                pending::<()>(),
            );
            let (_active_pair, result) = tokio::join!(exercise, proxy);
            assert!(
                result.is_err(),
                "accept error {errno} should stop the relay"
            );
        })
        .await
        .unwrap_or_else(|_| panic!("accept error {errno} did not stop the relay"));
    }
}

fn poll_write(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Poll<io::Result<usize>> {
    Pin::new(stream).poll_write(&mut Context::from_waker(Waker::noop()), bytes)
}

#[tokio::test(flavor = "current_thread")]
async fn the_first_blocked_write_renews_the_deadline_once_and_can_drain() {
    const IDLE: Duration = Duration::from_secs(30);
    const SEPARATION: Duration = Duration::from_millis(100);

    timeout(TEST_LIMIT, async {
        let (mut writer, mut drain) = duplex(1);
        writer
            .write_u8(0x31)
            .await
            .expect("fill one-byte write buffer");
        let mut peer = Peer::new(writer);
        let original_deadline = peer.idle_deadline();

        sleep(SEPARATION).await;
        let submitted_at = Instant::now();
        assert!(submitted_at < original_deadline);
        let submitted = [0x42];
        assert!(poll_write(&mut peer, &submitted).is_pending());
        let blocked_deadline = peer.idle_deadline();
        assert!(blocked_deadline > original_deadline);
        assert!(
            blocked_deadline >= submitted_at + IDLE,
            "a new blocked write must receive a full inactivity allowance"
        );

        sleep(SEPARATION).await;
        assert!(poll_write(&mut peer, &submitted).is_pending());
        assert_eq!(peer.idle_deadline(), blocked_deadline);

        assert_eq!(
            drain.read_u8().await.expect("drain the prefilled byte"),
            0x31
        );
        assert!(matches!(
            poll_write(&mut peer, &submitted),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(
            drain.read_u8().await.expect("read the submitted byte"),
            0x42
        );
    })
    .await
    .expect("complete the bounded blocked-write exercise");
}
