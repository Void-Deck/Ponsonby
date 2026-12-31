// SPDX-License-Identifier: AGPL-3.0-only

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use super::TemporaryDirectory;

pub(super) const HOST: &str = "localhost";
pub(super) const WATCHDOG: Duration = Duration::from_secs(8);

pub(super) enum Step {
    Reply(&'static [u8]),
    Ehlo,
    Command(Vec<u8>),
    Data(Vec<u8>),
    Pause(Duration),
    Signal(oneshot::Sender<()>),
    CloseWithin(Duration),
}

impl Step {
    pub(super) fn command(command: impl Into<Vec<u8>>) -> Self {
        Self::Command(command.into())
    }
}

pub(super) async fn listen() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

pub(super) async fn start(steps: Vec<Step>) -> (u16, JoinHandle<TcpListener>) {
    start_with_server(steps, &tls_material().0).await
}

pub(super) async fn start_with_server(
    steps: Vec<Step>,
    server: &Arc<ServerConfig>,
) -> (u16, JoinHandle<TcpListener>) {
    let listener = listen().await;
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(Arc::clone(server));
    let peer = tokio::spawn(async move {
        timeout(WATCHDOG, async {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = acceptor
                .accept(stream)
                .await
                .expect("negotiate fixture TLS");
            let mut smtp = BufReader::new(stream);
            for step in steps {
                match step {
                    Step::Reply(reply) => {
                        // A short scripted reply block stays in one TLS application record.
                        let written = smtp.get_mut().write(reply).await.unwrap();
                        assert_eq!(written, reply.len());
                        smtp.get_mut().flush().await.unwrap();
                    }
                    Step::Ehlo => {
                        let line = read_line(&mut smtp).await;
                        let name = line
                            .strip_prefix(b"EHLO ")
                            .and_then(|bytes| bytes.strip_suffix(b"\r\n"))
                            .expect("send an EHLO command");
                        assert!(!name.is_empty());
                        assert!(name.iter().all(u8::is_ascii_graphic));
                    }
                    Step::Command(expected) => {
                        assert_eq!(read_line(&mut smtp).await, expected);
                    }
                    Step::Data(expected) => {
                        let mut message = Vec::new();
                        loop {
                            let line = read_line(&mut smtp).await;
                            if line == b".\r\n" {
                                break;
                            }
                            message.extend(line);
                            assert!(
                                message.len() <= expected.len(),
                                "SMTP DATA exceeded the exact approved bytes"
                            );
                        }
                        assert_eq!(message, expected);
                    }
                    Step::Pause(delay) => sleep(delay).await,
                    Step::Signal(signal) => signal.send(()).expect("test is waiting for DATA"),
                    Step::CloseWithin(limit) => {
                        timeout(limit, expect_close(&mut smtp))
                            .await
                            .expect("submission closed the socket without another reply");
                    }
                }
            }
        })
        .await
        .expect("SMTP fixture completed before watchdog");
        listener
    });
    (port, peer)
}

pub(super) async fn finish(peer: JoinHandle<TcpListener>) {
    let listener = peer.await.unwrap().into_std().unwrap();
    super::assert_no_connection(&listener);
}

async fn read_line(smtp: &mut (impl AsyncBufRead + Unpin)) -> Vec<u8> {
    let mut line = Vec::new();
    smtp.read_until(b'\n', &mut line).await.unwrap();
    assert!(line.ends_with(b"\r\n"), "incomplete SMTP request");
    line
}

async fn expect_close(smtp: &mut (impl AsyncBufRead + Unpin)) {
    let mut trailing = Vec::new();
    let first = smtp.read_until(b'\n', &mut trailing).await;
    let end = if first.is_ok() && trailing == b"QUIT\r\n" {
        trailing.clear();
        smtp.read_until(b'\n', &mut trailing).await
    } else {
        first
    };
    match end {
        Ok(0) => (),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => (),
        _ => panic!("unexpected client traffic after the terminal SMTP reply"),
    }
    assert!(trailing.is_empty());
}

pub(super) fn tls_material() -> &'static (Arc<ServerConfig>, RootCertStore) {
    static MATERIAL: OnceLock<(Arc<ServerConfig>, RootCertStore)> = OnceLock::new();
    MATERIAL.get_or_init(|| {
        let temporary = TemporaryDirectory::new();
        let directory = &temporary.0;
        fs::write(
            directory.join("cert.cnf"),
            "\
[req]
prompt = no
distinguished_name = subject
[subject]
CN = Ponsonby fictional SMTP fixture
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
",
        )
        .unwrap();
        openssl(
            directory,
            &[
                "req",
                "-new",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-config",
                "cert.cnf",
                "-extensions",
                "ca",
                "-out",
                "ca.pem",
                "-keyout",
                "ca.key",
            ],
        );
        openssl(
            directory,
            &[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-config",
                "cert.cnf",
                "-out",
                "server.csr",
                "-keyout",
                "server.pem",
            ],
        );
        openssl(
            directory,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-set_serial",
                "2",
                "-days",
                "1",
                "-extfile",
                "cert.cnf",
                "-extensions",
                "server",
                "-outform",
                "DER",
                "-out",
                "server.der",
            ],
        );
        openssl(
            directory,
            &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
        );
        openssl(
            directory,
            &[
                "rsa",
                "-in",
                "server.pem",
                "-outform",
                "DER",
                "-out",
                "key.der",
            ],
        );
        let read = |file: &str| fs::read(directory.join(file)).unwrap();
        let cert = CertificateDer::from(read("server.der"));
        let key = PrivateKeyDer::try_from(read("key.der")).expect("fixture TLS private key");
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(read("ca.der"))).unwrap();
        #[expect(
            deprecated,
            reason = "the SMTP fixture uses the pinned classical ring provider"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        (Arc::new(server), roots)
    })
}

fn openssl(directory: &Path, args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("launch openssl for the SMTP fixture");
    assert!(status.success(), "generate fictional SMTP TLS material");
}
