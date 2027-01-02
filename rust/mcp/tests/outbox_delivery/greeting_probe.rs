// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::outbox::approval::SmtpEndpoint;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use super::SMTP_BUDGET;
use super::peer::{self, HOST, WATCHDOG};

async fn assert_no_smtp_bytes(stream: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0; 1];
    match stream.read(&mut byte).await {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => {}
        Ok(_) => panic!("greeting probe sent SMTP data"),
        Err(error) => panic!("could not observe greeting probe closing TLS: {error}"),
    }
}

async fn probe_greeting(reply: Option<&[u8]>, budget: Duration) -> bool {
    let listener = peer::listen().await;
    let (server, roots) = peer::tls_material();
    let destination =
        SmtpEndpoint::new(HOST, listener.local_addr().unwrap().port(), roots, budget).unwrap();
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(Arc::clone(server))
            .accept(socket)
            .await
            .expect("negotiate fixture TLS with the enrolled name");
        if let Some(reply) = reply {
            stream.write_all(reply).await.unwrap();
            stream.flush().await.unwrap();
        }
        assert_no_smtp_bytes(&mut stream).await;
    };
    let (accepted, ()) = tokio::join!(destination.check_greeting(), peer);
    accepted
}

#[tokio::test]
async fn greeting_probe_requires_a_well_formed_smtp_220_reply() {
    let greetings: [(&[u8], bool); 5] = [
        (b"220 localhost fixture\r\n", true),
        (b"220-localhost fixture\r\n220 ready\r\n", true),
        (b"421 temporarily unavailable\r\n", false),
        (b"220x invalid separator\r\n", false),
        (b"220 missing carriage return\n", false),
    ];
    for (reply, expected) in greetings {
        let accepted = timeout(WATCHDOG, probe_greeting(Some(reply), SMTP_BUDGET))
            .await
            .expect("greeting probe and fixture finished before the watchdog");
        assert_eq!(accepted, expected, "fixture greeting {reply:?}");
    }
}

#[tokio::test]
async fn greeting_probe_rejects_a_certificate_for_another_name() {
    let listener = peer::listen().await;
    let (server, roots) = peer::tls_material();
    let destination = SmtpEndpoint::new(
        "other-submission.example.test",
        listener.local_addr().unwrap().port(),
        roots,
        SMTP_BUDGET,
    )
    .unwrap();
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let handshake = TlsAcceptor::from(Arc::clone(server)).accept(socket).await;
        assert!(handshake.is_err(), "client accepted the wrong TLS identity");
    };
    let (accepted, ()) = timeout(WATCHDOG, async {
        tokio::join!(destination.check_greeting(), peer)
    })
    .await
    .expect("TLS identity check finished before the watchdog");
    assert!(!accepted);
}

#[tokio::test]
async fn greeting_probe_bounds_waiting_for_a_stalled_smtp_peer() {
    // Generate the ephemeral certificate before starting the deadline check.
    peer::tls_material();
    let probe = probe_greeting(None, Duration::from_secs(1));
    let accepted = timeout(Duration::from_secs(2), probe)
        .await
        .expect("stalled greeting did not finish within the fixture watchdog");
    assert!(!accepted);
}
