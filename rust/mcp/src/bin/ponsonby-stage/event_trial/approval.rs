// SPDX-License-Identifier: AGPL-3.0-only

use std::future::{Future, poll_fn};
use std::io::{ErrorKind, Read};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout};

use super::control::authorize;

type Peer = BufReader<UnixStream>;

const TEST_LIMIT: Duration = Duration::from_secs(5);
const TRIAL_LIMIT: Duration = Duration::from_secs(30);

async fn exchange<F>(scenario: impl FnOnce(Peer, Peer) -> F) -> Result<(), &'static str>
where
    F: Future,
{
    let (reader, service_reader) = UnixStream::pair().expect("create reader pair");
    let (operator, service_operator) = UnixStream::pair().expect("create operator pair");
    let mut reader = reader.into_std().expect("take reader peer");
    let mut operator = operator.into_std().expect("take operator peer");

    timeout(TEST_LIMIT, async {
        let authorization = async move {
            authorize(
                &mut BufReader::new(service_reader),
                Instant::now() + TRIAL_LIMIT,
                &mut BufReader::new(service_operator),
            )
            .await
        };
        let mut authorization = pin!(authorization);
        poll_fn(|context| {
            assert!(
                authorization.as_mut().poll(context).is_pending(),
                "authorization completed before the reader armed"
            );
            Poll::Ready(())
        })
        .await;

        // Read the socket directly after polling authorization, without a timing window.
        require_open_and_quiet(&mut reader, "reader received output before arming");
        require_open_and_quiet(&mut operator, "operator was prompted before arming");
        let reader = BufReader::new(UnixStream::from_std(reader).expect("restore reader peer"));
        let operator =
            BufReader::new(UnixStream::from_std(operator).expect("restore operator peer"));
        let (outcome, _connected_peers) = tokio::join!(authorization, scenario(reader, operator));
        outcome
    })
    .await
    .expect("authorization exceeded the fixture deadline")
}

fn require_open_and_quiet(peer: &mut StdUnixStream, failure: &str) {
    let no_bytes = peer
        .read(&mut [0; 1])
        .is_err_and(|error| error.kind() == ErrorKind::WouldBlock);
    assert!(no_bytes, "{failure}");
}

async fn send(peer: &mut Peer, frame: &[u8]) {
    peer.get_mut()
        .write_all(frame)
        .await
        .expect("send a local approval frame");
}

async fn receive(peer: &mut Peer) -> Vec<u8> {
    let mut frame = Vec::new();
    peer.read_until(b'\n', &mut frame)
        .await
        .expect("receive a local approval frame");
    frame
}

async fn confirmation(operator: &mut Peer) -> Vec<u8> {
    let prompt = receive(operator).await;
    let digits = prompt
        .strip_prefix(b"confirm ")
        .and_then(|line| line.strip_suffix(b"\n"))
        .expect("invalid private confirmation prompt framing");
    assert!(
        digits.len() == 6
            && digits
                .iter()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(digit)),
        "invalid private confirmation code shape"
    );
    let mut reply = digits.to_vec();
    reply.push(b'\n');
    reply
}

async fn require_fire(reader: &mut Peer) {
    let command = receive(reader).await;
    assert!(
        command == b"fire\n",
        "reader did not receive the exact fire instruction"
    );
}

async fn require_no_fire(reader: &mut Peer) {
    let count = reader
        .read(&mut [0; 1])
        .await
        .expect("read reader closure after refusal");
    assert!(
        count == 0,
        "reader received an instruction without approval"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn exact_confirmation_and_reader_allow_authorize() {
    for (decision, accepted) in [
        (b"allow\n".as_slice(), true),
        (b"allow \n".as_slice(), false),
        (b"allow".as_slice(), false),
    ] {
        let outcome = exchange(|mut reader, mut operator| async move {
            send(&mut reader, b"armed\n").await;
            let reply = confirmation(&mut operator).await;
            send(&mut operator, &reply).await;
            require_fire(&mut reader).await;
            send(&mut reader, decision).await;
            if !accepted {
                reader
                    .shutdown()
                    .await
                    .expect("end invalid reader decision");
            }
            (reader, operator)
        })
        .await;
        assert!(
            outcome.is_ok() == accepted,
            "authorization did not enforce the exact reader decision frame"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_and_truncated_confirmation_cannot_fire() {
    for complete in [true, false] {
        let outcome = exchange(|mut reader, mut operator| async move {
            send(&mut reader, b"armed\n").await;
            let mut reply = confirmation(&mut operator).await;
            if complete {
                reply[0] = if reply[0] == b'0' { b'1' } else { b'0' };
            } else {
                reply.pop();
            }
            send(&mut operator, &reply).await;
            operator.shutdown().await.expect("end invalid confirmation");
            require_no_fire(&mut reader).await;
            (reader, operator)
        })
        .await;
        assert!(outcome.is_err(), "invalid operator confirmation authorized");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn input_before_arming_cannot_preapprove() {
    let outcome = exchange(|mut reader, mut operator| async move {
        send(&mut operator, b"zzzzzz\n").await;
        operator.shutdown().await.expect("end unprompted input");
        send(&mut reader, b"armed\n").await;
        require_no_fire(&mut reader).await;
        (reader, operator)
    })
    .await;
    assert!(outcome.is_err(), "unprompted operator input authorized");
}

#[tokio::test(flavor = "current_thread")]
async fn reader_withdrawal_does_not_wait_for_the_operator() {
    let outcome = exchange(|mut reader, mut operator| async move {
        send(&mut reader, b"armed\n").await;
        confirmation(&mut operator).await;
        reader.shutdown().await.expect("withdraw from the trial");
        require_no_fire(&mut reader).await;
        (reader, operator)
    })
    .await;
    assert!(outcome.is_err(), "withdrawn trial authorized");
}

#[tokio::test(flavor = "current_thread")]
async fn operator_disconnect_closes_the_reader_before_arming() {
    let outcome = exchange(|mut reader, operator| async move {
        drop(operator);
        require_no_fire(&mut reader).await;
        reader
    })
    .await;
    assert!(
        outcome.is_err(),
        "trial authorized after the operator disconnected before arming"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn operator_disconnect_closes_the_reader_before_allow() {
    let outcome = exchange(|mut reader, mut operator| async move {
        send(&mut reader, b"armed\n").await;
        let reply = confirmation(&mut operator).await;
        send(&mut operator, &reply).await;
        require_fire(&mut reader).await;
        drop(operator);
        require_no_fire(&mut reader).await;
        reader
    })
    .await;
    assert!(
        outcome.is_err(),
        "trial authorized after the operator disconnected before allow"
    );
}
