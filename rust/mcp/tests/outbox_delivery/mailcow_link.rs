// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    ApprovalError, ApprovalState, HOLDER, HOST, MAIL_FROM_ACCEPTED, SECRET, SENDER, SMTP_BUDGET,
    SmtpAccess, SmtpCredential, SmtpEndpoint, Snapshot, Step, SubmissionOutcome,
    TemporaryDirectory, WATCHDOG, assert_no_connection, assert_state, greeting, idle_listener,
    imap_tls, peer, sent, through_data,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ponsonby_mcp::outbox::approval::SentStatus;
use ponsonby_mcp::socket_proxy::MailcowLink;
use rustls::RootCertStore;
use std::fs;
use std::future::pending;
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const SECOND_SENDER: &str = "second-sender@smtp-fixture.example";
const SECOND_SECRET: &str = "fictional-second-delivery-secret";
const LOOPBACK: &str = "127.0.0.1";
const SUBMISSION: &str = "submission.sock";

fn scratch() -> TemporaryDirectory {
    // Keep the canonical socket paths below the macOS Unix socket length limit.
    let output = Command::new("mktemp")
        .args(["-d", "/tmp/ponsonby-link.XXXXXXXX"])
        .output()
        .expect("create a short private relay fixture directory");
    assert!(output.status.success());
    let path = String::from_utf8(output.stdout).unwrap();
    TemporaryDirectory(fs::canonicalize(path.trim_end()).unwrap())
}

fn link(imaps: &TcpListener, https: &TcpListener) -> MailcowLink {
    let port = |listener: &TcpListener| listener.local_addr().unwrap().port().to_string();
    MailcowLink::new(LOOPBACK, &port(imaps), LOOPBACK, &port(https)).unwrap()
}

fn endpoint(directory: &Path, uid: u32, roots: &RootCertStore) -> SmtpEndpoint {
    SmtpEndpoint::via_mailcow_link(HOST, directory, uid, roots, SMTP_BUDGET)
        .expect("admit the private submission socket")
}

struct Relay {
    imaps: TcpListener,
    https: TcpListener,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Relay {
    async fn start(directory: &Path, uid: u32, submission: Option<(u16, u32)>) -> Self {
        let imaps = idle_listener();
        let https = idle_listener();
        let mut link = link(&imaps, &https);
        if let Some((port, reader)) = submission {
            link = link
                .with_submission(LOOPBACK, &port.to_string(), reader)
                .unwrap();
        }

        let (stop, shutdown) = oneshot::channel();
        let directory = directory.to_owned();
        let service_directory = directory.clone();
        let task = tokio::spawn(async move {
            link.serve(&service_directory, uid, async {
                let _ = shutdown.await;
            })
            .await
        });
        let mut sockets = vec!["imaps.sock", "https.sock"];
        if submission.is_some() {
            sockets.push(SUBMISSION);
        }
        timeout(WATCHDOG, async {
            while !sockets.iter().all(|socket| {
                fs::symlink_metadata(directory.join(socket))
                    .is_ok_and(|metadata| metadata.file_type().is_socket())
            }) {
                assert!(!task.is_finished(), "Mailcow link exited before binding");
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Mailcow link bound its sockets before the watchdog");

        Self {
            imaps,
            https,
            stop,
            task,
        }
    }

    async fn finish(self) {
        self.stop.send(()).expect("Mailcow link still serving");
        timeout(WATCHDOG, self.task)
            .await
            .expect("Mailcow link shutdown completed")
            .expect("Mailcow link task joined")
            .expect("Mailcow link shut down successfully");
        assert_no_connection(&self.imaps);
        assert_no_connection(&self.https);
    }
}

async fn check_access(endpoint: &SmtpEndpoint, sender: &str, secret: &str) -> SmtpAccess {
    let credential = SmtpCredential::new(sender, secret).unwrap();
    timeout(WATCHDOG, endpoint.check_access(&credential))
        .await
        .expect("SMTP access check completed before the watchdog")
}

async fn assert_default_and_reader_restrictions(directory: &Path, uid: u32) {
    let roots = &peer::tls_material().1;
    let relay = Relay::start(directory, uid, None).await;
    assert!(!directory.join(SUBMISSION).exists());
    assert!(SmtpEndpoint::via_mailcow_link(HOST, directory, uid, roots, SMTP_BUDGET).is_none());
    relay.finish().await;

    let listener = idle_listener();
    let different_uid = if uid == 1 { 2 } else { 1 };
    let relay = Relay::start(
        directory,
        uid,
        Some((listener.local_addr().unwrap().port(), different_uid)),
    )
    .await;
    // The socket owner can open the path. The link still owes a peer-UID check.
    let mut client = UnixStream::connect(directory.join(SUBMISSION))
        .await
        .unwrap();
    let error = timeout(WATCHDOG, client.read_u8())
        .await
        .expect("unauthorized reader was disconnected")
        .expect_err("unauthorized reader received a byte");
    assert!(matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ));
    relay.finish().await;
    assert_no_connection(&listener);
}

async fn assert_verified_access_only(directory: &Path, uid: u32) {
    for (sender, secret, reply, expected) in [
        (
            SENDER,
            SECRET,
            b"235 authenticated\r\n".as_slice(),
            SmtpAccess::Authenticated,
        ),
        (
            SECOND_SENDER,
            SECOND_SECRET,
            b"235 authenticated\r\n",
            SmtpAccess::Authenticated,
        ),
        (
            SECOND_SENDER,
            SECRET,
            b"535 invalid mailbox credential\r\n",
            SmtpAccess::CredentialRejected,
        ),
    ] {
        let mut script = greeting();
        let response = STANDARD.encode(format!("\0{sender}\0{secret}"));
        script.extend([
            Step::Reply(b"250-localhost\r\n250 AUTH PLAIN\r\n"),
            Step::command(b"AUTH PLAIN\r\n".to_vec()),
            Step::Reply(b"334 \r\n"),
            Step::command(format!("{response}\r\n")),
            Step::Reply(reply),
            Step::CloseWithin(Duration::from_secs(2)),
        ]);
        let (port, smtp) = peer::start(script).await;
        let relay = Relay::start(directory, uid, Some((port, uid))).await;
        let endpoint = endpoint(directory, uid, &peer::tls_material().1);

        assert_eq!(check_access(&endpoint, sender, secret).await, expected);
        peer::finish(smtp).await;
        relay.finish().await;
    }
}

async fn assert_unverified_peers_cannot_authenticate(directory: &Path, uid: u32) {
    let (localhost, _) = peer::tls_material();
    let (other_name, other_roots, _, _) = imap_tls::material();
    assert_ne!(HOST, imap_tls::SERVER_NAME);
    for (case, server) in [("untrusted CA", localhost), ("wrong DNS name", &other_name)] {
        // Trust the second peer's CA independently of its different DNS name.
        let listener = peer::listen().await;
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server.clone());
        let smtp = tokio::spawn(async move {
            timeout(WATCHDOG, async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut first_byte = [0];
                assert_eq!(stream.peek(&mut first_byte).await.unwrap(), 1, "{case}");
                assert_eq!(first_byte, [0x16], "only TLS can begin the SMTP connection");
                assert!(acceptor.accept(stream).await.is_err(), "{case}");
            })
            .await
            .expect("TLS refusal observed at the fixed submission peer");
            listener
        });
        let relay = Relay::start(directory, uid, Some((port, uid))).await;
        let endpoint = endpoint(directory, uid, &other_roots);

        assert_eq!(
            check_access(&endpoint, SENDER, SECRET).await,
            SmtpAccess::Unavailable,
            "{case}"
        );
        peer::finish(smtp).await;
        relay.finish().await;
    }
}

fn private_directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

#[derive(Clone, Copy)]
enum Replacement {
    Socket,
    Directory,
}

async fn assert_endpoint_rejects_replacements(directory: &Path, uid: u32) {
    let upstream = idle_listener();
    let port = upstream.local_addr().unwrap().port();
    let roots = &peer::tls_material().1;
    let relay = Relay::start(directory, uid, Some((port, uid))).await;
    let socket = directory.join(SUBMISSION);
    let owner_only = fs::metadata(directory).unwrap().permissions();
    let socket_permissions = fs::metadata(&socket).unwrap().permissions();

    fs::set_permissions(directory, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(SmtpEndpoint::via_mailcow_link(HOST, directory, uid, roots, SMTP_BUDGET).is_none());
    fs::set_permissions(directory, owner_only).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(SmtpEndpoint::via_mailcow_link(HOST, directory, uid, roots, SMTP_BUDGET).is_none());
    fs::set_permissions(&socket, socket_permissions.clone()).unwrap();

    for replacement in [Replacement::Socket, Replacement::Directory] {
        let original = endpoint(directory, uid, roots);
        let retired = match replacement {
            Replacement::Socket => directory.join("retired.sock"),
            Replacement::Directory => directory.with_file_name("retired"),
        };
        let replaced: &Path = match replacement {
            Replacement::Socket => &socket,
            Replacement::Directory => directory,
        };
        fs::rename(replaced, &retired).unwrap();
        if matches!(replacement, Replacement::Directory) {
            private_directory(directory);
        }
        let substitute = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, socket_permissions.clone()).unwrap();
        substitute.set_nonblocking(true).unwrap();

        assert_eq!(
            check_access(&original, SENDER, SECRET).await,
            SmtpAccess::Unavailable
        );
        assert_eq!(
            substitute.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_no_connection(&upstream);

        fs::remove_file(&socket).unwrap();
        if matches!(replacement, Replacement::Directory) {
            fs::remove_dir(directory).unwrap();
        }
        fs::rename(retired, replaced).unwrap();
    }
    relay.finish().await;
}

async fn assert_approval_binds_the_sender(directory: &Path, uid: u32) {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("link-wrong-sender", "Approval belongs to the saved sender");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let review = snapshot.review(&ledger, &id);
    let smtp = idle_listener();
    let port = smtp.local_addr().unwrap().port();
    let relay = Relay::start(directory, uid, Some((port, uid))).await;
    let endpoint = endpoint(directory, uid, &peer::tls_material().1);
    let other = SmtpCredential::new(SECOND_SENDER, SECOND_SECRET).unwrap();

    let result = timeout(
        WATCHDOG,
        ledger.submit_approved(
            &id,
            HOLDER,
            &review,
            || Some(snapshot.fresh(&saved)),
            &endpoint,
            &other,
        ),
    )
    .await
    .expect("mismatched sender rejected before the watchdog");
    assert_eq!(result, Ok(SubmissionOutcome::Rejected));
    assert_state(&database.reopen(), &id, ApprovalState::Rejected);
    relay.finish().await;
    assert_no_connection(&smtp);
}

async fn assert_delivery_and_copy_outcomes(directory: &Path, uid: u32) {
    let cases = [
        (
            "link-accepted",
            Some(b"250 queued\r\n".as_slice()),
            SubmissionOutcome::AcceptedWithCopy(SentStatus::Saved),
            ApprovalState::Accepted,
        ),
        (
            "link-uncertain",
            None,
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
    ];
    for (case, reply, outcome, state) in cases {
        let database = TemporaryDirectory::new();
        let mut ledger = database.ledger();
        let snapshot = Snapshot::new(case, "Preserve the submission outcome").reply();
        let imap = idle_listener();
        let account = sent::account(imap.local_addr().unwrap());
        let authority = sent::Authority::active();
        let sent_scope = sent::sent_scope(&snapshot);
        let saved = snapshot
            .saved()
            .with_sent_copy(sent::copy(&sent_scope, &account, &authority))
            .unwrap();
        let fresh = || Some(snapshot.fresh(&saved));
        let id = ledger
            .request(&snapshot.reference.revision, super::EXPIRES, fresh)
            .unwrap();
        let review = ledger.review(&id, HOLDER, fresh).unwrap();

        let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        let copy_peer = reply.map(|reply| {
            steps.extend([
                Step::Reply(reply),
                Step::CloseWithin(Duration::from_secs(2)),
            ]);
            sent::expect_saved_copy(imap.try_clone().unwrap(), &snapshot)
        });
        let (port, smtp) = peer::start(steps).await;
        let relay = Relay::start(directory, uid, Some((port, uid))).await;
        let endpoint = endpoint(directory, uid, &peer::tls_material().1);
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        assert_eq!(
            timeout(
                WATCHDOG,
                ledger.submit_approved(&id, HOLDER, &review, fresh, &endpoint, &credential)
            )
            .await
            .expect("SMTP result observed before the watchdog"),
            Ok(outcome),
            "{case}"
        );
        if let Some(copy_peer) = copy_peer {
            copy_peer.join().expect("private Sent copy completed");
        }

        drop(ledger);
        let mut ledger = database.reopen();
        assert_state(&ledger, &id, state);
        assert_eq!(
            timeout(
                WATCHDOG,
                ledger.submit_approved(&id, HOLDER, &review, fresh, &endpoint, &credential)
            )
            .await
            .expect("closed approval returned before the watchdog"),
            Err(ApprovalError::Closed),
            "{case}"
        );
        assert_eq!(
            ledger.request(&snapshot.reference.revision, super::EXPIRES, fresh),
            Err(ApprovalError::AlreadyRequested),
            "{case}"
        );
        peer::finish(smtp).await;
        relay.finish().await;
        assert_no_connection(&imap);
    }
}

#[tokio::test]
async fn submission_endpoint_rejects_regular_files_and_symbolic_links() {
    let scratch = scratch();
    let uid = fs::metadata(&scratch.0).unwrap().uid();
    if uid == 0 {
        // The non-root ownership control cannot be established as root.
        return;
    }
    let real_parent = scratch.0.join("real");
    private_directory(&real_parent);
    let directory = real_parent.join("link");
    private_directory(&directory);
    let candidate = scratch.0.join("candidate");
    private_directory(&candidate);

    let roots = &peer::tls_material().1;
    let admits =
        |path: &Path| SmtpEndpoint::via_mailcow_link(HOST, path, uid, roots, SMTP_BUDGET).is_some();
    let candidate_socket = candidate.join(SUBMISSION);
    fs::write(&candidate_socket, b"ordinary file").unwrap();
    fs::set_permissions(&candidate_socket, fs::Permissions::from_mode(0o660)).unwrap();
    assert_eq!(fs::metadata(&candidate_socket).unwrap().uid(), uid);
    assert!(!admits(&candidate), "a same-owner 0660 file is refused");
    fs::remove_file(&candidate_socket).unwrap();

    let upstream = idle_listener();
    let port = upstream.local_addr().unwrap().port();
    let relay = Relay::start(&directory, uid, Some((port, uid))).await;
    assert!(admits(&directory), "the real socket is accepted directly");

    symlink(directory.join(SUBMISSION), &candidate_socket).unwrap();
    assert!(
        !admits(&candidate),
        "a symlink to the valid socket is refused"
    );
    fs::remove_file(&candidate_socket).unwrap();
    let candidate_relay = Relay::start(&candidate, uid, Some((port, uid))).await;
    assert!(
        admits(&candidate),
        "the candidate directory accepts a real socket"
    );

    let linked_parent = scratch.0.join("alias");
    symlink(&real_parent, &linked_parent).unwrap();
    let linked_directory = linked_parent.join("link");
    assert!(
        !admits(&linked_directory),
        "a symlinked ancestor is refused"
    );

    candidate_relay.finish().await;
    relay.finish().await;
    assert_no_connection(&upstream);
}

#[tokio::test]
async fn restricted_submission_uses_the_fixed_mailcow_link_and_preserves_approval() {
    let scratch = scratch();
    let directory = scratch.0.join("link");
    private_directory(&directory);
    let uid = fs::metadata(&directory).unwrap().uid();
    let imaps = idle_listener();
    let https = idle_listener();
    let smtp = idle_listener();
    let port = smtp.local_addr().unwrap().port().to_string();
    assert!(
        link(&imaps, &https)
            .with_submission(LOOPBACK, &port, 0)
            .is_none()
    );

    if uid == 0 {
        let link = link(&imaps, &https)
            .with_submission(LOOPBACK, &port, 1)
            .unwrap();
        let result = timeout(WATCHDOG, link.serve(&directory, uid, pending()))
            .await
            .expect("root launch refused before the watchdog");
        assert!(result.is_err());
        assert!(!directory.join(SUBMISSION).exists());
        assert_no_connection(&smtp);
        return;
    }

    assert_default_and_reader_restrictions(&directory, uid).await;
    assert_verified_access_only(&directory, uid).await;
    assert_unverified_peers_cannot_authenticate(&directory, uid).await;
    assert_endpoint_rejects_replacements(&directory, uid).await;
    assert_approval_binds_the_sender(&directory, uid).await;
    assert_delivery_and_copy_outcomes(&directory, uid).await;
}
