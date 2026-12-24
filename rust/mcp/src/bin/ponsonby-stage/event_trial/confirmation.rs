// SPDX-License-Identifier: AGPL-3.0-only

use super::{SocketPath, confirm};
use std::cell::Cell;
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout};

const TEST_LIMIT: Duration = Duration::from_secs(3);

async fn expect_fire(peer: &mut UnixStream) {
    let mut command = [0; 5];
    peer.read_exact(&mut command).await.unwrap();
    assert_eq!(&command, b"fire\n");
}

async fn expect_no_more_commands(peer: &mut UnixStream) {
    let mut remaining = Vec::new();
    peer.read_to_end(&mut remaining).await.unwrap();
    assert!(remaining.is_empty(), "unexpected operator command");
}

#[tokio::test(flavor = "current_thread")]
async fn exact_armed_approval_and_allow_complete_in_order() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let (prompted, prompt_started) = oneshot::channel();
    let (decide, approved) = oneshot::channel();
    let exchange = async move {
        let mut reader = BufReader::new(client);
        confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
            prompted.send(()).unwrap();
            Ok(approved)
        })
        .await
    };
    let broker = async {
        peer.write_all(b"armed\n").await.unwrap();
        prompt_started.await.unwrap();
        decide.send(true).unwrap();
        expect_fire(&mut peer).await;
        peer.write_all(b"allow\n").await.unwrap();
        expect_no_more_commands(&mut peer).await;
    };

    let (result, ()) = timeout(TEST_LIMIT, async { tokio::join!(exchange, broker) })
        .await
        .unwrap();
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_truncated_or_absent_arming_never_prompts() {
    for frame in [b"armed\r\n".as_slice(), b"armed", b""] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(frame).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reader = BufReader::new(client);

        let result = timeout(
            TEST_LIMIT,
            confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
                panic!("prompted before exact arming")
            }),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "accepted malformed arming {frame:?}");
        drop(reader);
        timeout(TEST_LIMIT, expect_no_more_commands(&mut peer))
            .await
            .unwrap();
    }

    let (client, mut peer) = UnixStream::pair().unwrap();
    let mut reader = BufReader::new(client);
    let result = timeout(
        TEST_LIMIT,
        confirm(&mut reader, Instant::now(), || {
            panic!("prompted after the arming deadline")
        }),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    drop(reader);
    timeout(TEST_LIMIT, expect_no_more_commands(&mut peer))
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_early_allow_cannot_authorize_fire() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    peer.write_all(b"armed\nallow\n").await.unwrap();
    let (decide, approved) = oneshot::channel();
    let mut reader = BufReader::new(client);

    let result = timeout(
        TEST_LIMIT,
        confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
            decide.send(true).unwrap();
            Ok(approved)
        }),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    drop(reader);
    timeout(TEST_LIMIT, expect_no_more_commands(&mut peer))
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn denial_and_operator_cancellation_never_send_fire() {
    for decision in [Some(false), None] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"armed\n").await.unwrap();
        let (decide, approved) = oneshot::channel();
        let prompted = Cell::new(false);
        let mut reader = BufReader::new(client);

        let result = timeout(
            TEST_LIMIT,
            confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
                prompted.set(true);
                if let Some(allow) = decision {
                    decide.send(allow).unwrap();
                }
                Ok(approved)
            }),
        )
        .await
        .unwrap();
        assert!(prompted.get());
        assert!(result.is_err());
        drop(reader);
        timeout(TEST_LIMIT, expect_no_more_commands(&mut peer))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn peer_eof_while_prompt_is_open_aborts_without_fire() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let (prompted, prompt_started) = oneshot::channel();
    let (decide, approved) = oneshot::channel();
    let exchange = async move {
        let mut reader = BufReader::new(client);
        confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
            prompted.send(()).unwrap();
            Ok(approved)
        })
        .await
    };
    let broker = async {
        peer.write_all(b"armed\n").await.unwrap();
        prompt_started.await.unwrap();
        peer.shutdown().await.unwrap();
        expect_no_more_commands(&mut peer).await;
        drop(decide);
    };

    let (result, ()) = timeout(TEST_LIMIT, async { tokio::join!(exchange, broker) })
        .await
        .unwrap();
    assert!(result.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn only_an_exact_allow_frame_can_confirm_fire() {
    for frame in [
        Some(b"deny\n".as_slice()),
        Some(b"allow\r\n"),
        Some(b"allow"),
        Some(b"allow\nallow\n"),
        Some(b""),
        None,
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        let (decide, approved) = oneshot::channel();
        let exchange = async move {
            let mut reader = BufReader::new(client);
            confirm(&mut reader, Instant::now() + TEST_LIMIT, || {
                decide.send(true).unwrap();
                Ok(approved)
            })
            .await
        };
        let broker = async {
            peer.write_all(b"armed\n").await.unwrap();
            expect_fire(&mut peer).await;
            if let Some(bytes) = frame {
                peer.write_all(bytes).await.unwrap();
                peer.shutdown().await.unwrap();
            }
            expect_no_more_commands(&mut peer).await;
        };

        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(exchange, broker)
        })
        .await
        .expect("bounded time to reject a missing or invalid approval");
        assert!(result.is_err(), "accepted invalid reply {frame:?}");
    }
}

struct SocketDirectory(PathBuf);

impl SocketDirectory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = Path::new("/tmp").canonicalize().unwrap().join(format!(
            "ponsonby-socket-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        Self(directory)
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.0).unwrap().uid()
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn socket_is_private_and_owner_drop_unlinks_its_path() {
    let directory = SocketDirectory::new();
    let path = directory.0.join("event.sock");
    let (_listener, socket) = SocketPath::bind(&directory.0, directory.uid()).unwrap();
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.uid(), directory.uid());
    assert_eq!(metadata.mode() & 0o077, 0);
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());

    drop(socket);
    assert_eq!(
        fs::symlink_metadata(&path).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(directory.0.is_dir());
}

#[test]
fn bind_refuses_an_alias_wrong_owner_nonprivate_or_occupied_directory() {
    let directory = SocketDirectory::new();
    let alias_directory = SocketDirectory::new();
    let alias = alias_directory.0.join("alias");
    symlink(&directory.0, &alias).unwrap();
    assert!(SocketPath::bind(&alias, directory.uid()).is_none());
    assert!(SocketPath::bind(&directory.0, directory.uid() ^ 1).is_none());

    fs::set_permissions(&directory.0, Permissions::from_mode(0o750)).unwrap();
    assert!(SocketPath::bind(&directory.0, directory.uid()).is_none());
    fs::set_permissions(&directory.0, Permissions::from_mode(0o700)).unwrap();

    let unrelated = directory.0.join("existing");
    fs::write(&unrelated, b"keep unrelated entry").unwrap();
    assert!(SocketPath::bind(&directory.0, directory.uid()).is_none());
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep unrelated entry");
    fs::remove_file(&unrelated).unwrap();

    let socket = directory.0.join("event.sock");
    fs::write(&socket, b"keep occupied socket path").unwrap();
    assert!(SocketPath::bind(&directory.0, directory.uid()).is_none());
    assert_eq!(fs::read(&socket).unwrap(), b"keep occupied socket path");
}

#[test]
fn owner_drop_preserves_a_different_socket_at_the_same_path() {
    let directory = SocketDirectory::new();
    let path = directory.0.join("event.sock");
    let (_listener, socket) = SocketPath::bind(&directory.0, directory.uid()).unwrap();
    fs::rename(&path, directory.0.join("moved.sock")).unwrap();
    let _replacement = UnixListener::bind(&path).unwrap();
    let replacement = fs::symlink_metadata(&path).unwrap();

    drop(socket);
    let remaining = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (remaining.dev(), remaining.ino()),
        (replacement.dev(), replacement.ino())
    );
}
