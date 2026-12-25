// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::str;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use tokio::io::{
    self, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream,
};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(10);
const SECRET: [u8; 32] = [0xc5; 32];
const SUBSCRIPTION: &str = "fictional-delivery-handoff";
const DENIED_SUBSCRIPTION: &str = "fictional-denied-handoff";
const CALLBACK: &str = "https://delivery-fixture.chatgpt.com/hook";

thread_local! {
    static HTTP_CONNECTIONS: RefCell<Option<mpsc::Sender<DuplexStream>>> = const { RefCell::new(None) };
}

pub(super) fn connect() -> DuplexStream {
    let (client, server) = io::duplex(8192);
    HTTP_CONNECTIONS.with(|connections| {
        let connections = connections.borrow();
        let sender = connections
            .as_ref()
            .expect("missing in-memory HTTP fixture");
        assert!(
            sender.try_send(server).is_ok(),
            "HTTP fixture received too many connections"
        );
    });
    client
}

struct HttpHook;

impl HttpHook {
    fn capture() -> (Self, mpsc::Receiver<DuplexStream>) {
        let (sender, receiver) = mpsc::channel(4);
        HTTP_CONNECTIONS.with(|connections| {
            assert!(
                connections.replace(Some(sender)).is_none(),
                "HTTP fixture already installed"
            );
        });
        (Self, receiver)
    }
}

impl Drop for HttpHook {
    fn drop(&mut self) {
        HTTP_CONNECTIONS.with(|connections| {
            connections.take();
        });
    }
}

struct PrivateRoot(PathBuf);

impl PrivateRoot {
    fn create() -> Self {
        let mut random = [0; 8];
        assert!(
            SystemRandom::new().fill(&mut random).is_ok(),
            "fixture randomness failed"
        );
        // Use a short canonical base to fit both Darwin and Linux Unix-socket paths.
        let base = Path::new("/tmp")
            .canonicalize()
            .expect("canonical fixture base");
        let root = base.join(format!("pon-event-{:016x}", u64::from_be_bytes(random)));
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("create private fixture root");
        Self(root)
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private broker directory");
        path
    }
}

impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Peer = BufReader<UnixStream>;

async fn receive_line<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> Vec<u8> {
    let mut frame = Vec::new();
    stream
        .take(4097)
        .read_until(b'\n', &mut frame)
        .await
        .expect("read fixture frame");
    assert!(
        frame.len() <= 4096 && frame.ends_with(b"\n"),
        "invalid bounded frame"
    );
    frame
}

async fn send(peer: &mut Peer, frame: &[u8]) {
    peer.get_mut()
        .write_all(frame)
        .await
        .expect("write private fixture frame");
}

async fn receive_hex(peer: &mut Peer, prefix: &[u8], digits: usize) -> String {
    let frame = receive_line(peer).await;
    let value = frame
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(b"\n"))
        .expect("invalid private response framing");
    assert!(
        value.len() == digits
            && value
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)),
        "invalid private response field"
    );
    str::from_utf8(value)
        .expect("private response was not ASCII")
        .to_owned()
}

async fn connect_peer(path: &Path) -> Peer {
    loop {
        match UnixStream::connect(path).await {
            Ok(stream) => return BufReader::new(stream),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                sleep(Duration::from_millis(10)).await;
            }
            Err(_) => panic!("cannot connect to the private daemon socket"),
        }
    }
}

async fn await_absent(path: &Path) {
    loop {
        match path.symlink_metadata() {
            Err(error) if error.kind() == ErrorKind::NotFound => return,
            Err(_) => panic!("cannot inspect the daemon socket"),
            Ok(_) => sleep(Duration::from_millis(10)).await,
        }
    }
}

struct Post {
    stream: BufReader<DuplexStream>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Post {
    async fn receive(receiver: &mut mpsc::Receiver<DuplexStream>) -> Self {
        let mut stream = BufReader::new(
            receiver
                .recv()
                .await
                .expect("expected an in-memory HTTP connection"),
        );
        assert!(
            receive_line(&mut stream).await == b"POST /hook HTTP/1.1\r\n",
            "invalid fixture HTTP request line"
        );
        let mut headers = BTreeMap::new();
        loop {
            let frame = receive_line(&mut stream).await;
            if frame == b"\r\n" {
                break;
            }
            assert!(headers.len() < 24, "too many fixture HTTP headers");
            let line = str::from_utf8(
                frame
                    .strip_suffix(b"\r\n")
                    .expect("invalid HTTP header framing"),
            )
            .expect("invalid fixture HTTP header encoding");
            let (key, value) = line.split_once(':').expect("invalid fixture HTTP header");
            let prior = headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
            assert!(prior.is_none(), "duplicate fixture HTTP header");
        }
        let length = headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|length| *length <= 4096)
            .expect("missing or invalid fixture HTTP body length");
        let mut body = vec![0; length];
        stream
            .read_exact(&mut body)
            .await
            .expect("read exact fixture HTTP body");
        assert!(
            stream.buffer().is_empty(),
            "unexpected data after fixture HTTP body"
        );
        Self {
            stream,
            headers,
            body,
        }
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("invalid fixture HTTP JSON"))
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map(String::as_str)
            .expect("missing delivery signature or identity header")
    }

    async fn reply(self, body: &Value) {
        self.reply_with_status("200 OK", body).await;
    }

    async fn reply_with_status(mut self, status: &str, body: &Value) {
        let body = serde_json::to_vec(body).expect("serialize fixture HTTP response");
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let stream = self.stream.get_mut();
        stream
            .write_all(headers.as_bytes())
            .await
            .expect("write fixture HTTP response headers");
        stream
            .write_all(&body)
            .await
            .expect("write fixture HTTP response body");
        stream
            .shutdown()
            .await
            .expect("finish fixture HTTP response");
    }
}

async fn arm_trial(
    receiver: &mut mpsc::Receiver<DuplexStream>,
    control_path: &Path,
    event_path: &Path,
    subscription: &str,
) -> (Peer, Peer) {
    let mut operator = connect_peer(control_path).await;
    send(&mut operator, b"T").await;
    let trial = receive_hex(&mut operator, b"trial ", 32).await;
    let mut reader = connect_peer(event_path).await;
    let offer = json!({
        "trial": trial,
        "url": CALLBACK,
        "secret": format!("whsec_{}", STANDARD.encode(SECRET)),
        "id": subscription,
    });
    let mut frame = serde_json::to_vec(&offer).expect("serialize fictional offer");
    frame.push(b'\n');
    send(&mut reader, &frame).await;

    let post = Post::receive(receiver).await;
    verify_signature(&post, subscription);
    let challenge = post.json();
    assert!(
        challenge["type"] == "verification",
        "first callback did not verify the subscription"
    );
    let challenge = challenge["challenge"]
        .as_str()
        .filter(|value| !value.is_empty())
        .expect("verification did not contain a challenge");
    post.reply(&json!({ "challenge": challenge })).await;
    assert!(
        receive_line(&mut reader).await == b"verified\n",
        "reader was not notified of verification"
    );
    send(&mut reader, b"armed\n").await;
    let mut confirmation = receive_hex(&mut operator, b"confirm ", 6)
        .await
        .into_bytes();
    confirmation.push(b'\n');
    send(&mut operator, &confirmation).await;
    assert!(
        receive_line(&mut reader).await == b"fire\n",
        "reader did not receive the delivery request"
    );
    (reader, operator)
}

fn verify_signature(post: &Post, subscription: &str) {
    assert!(
        post.header("x-mcp-subscription-id") == subscription,
        "wrong callback subscription identity"
    );
    let identifier = post.header("webhook-id");
    let timestamp = post.header("webhook-timestamp");
    assert!(
        !identifier.is_empty() && timestamp.parse::<u64>().is_ok_and(|seconds| seconds != 0),
        "invalid delivery identifier or timestamp"
    );
    let signature = post
        .header("webhook-signature")
        .strip_prefix("v1,")
        .expect("invalid delivery signature framing");
    let digest = STANDARD
        .decode(signature)
        .unwrap_or_else(|_| panic!("invalid delivery signature encoding"));
    let mut message = format!("{identifier}.{timestamp}.").into_bytes();
    message.extend_from_slice(&post.body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &SECRET);
    assert!(
        hmac::verify(&key, &message, &digest).is_ok(),
        "callback body signature verification failed"
    );
}

fn verified_receipt(post: &Post) -> String {
    verify_signature(post, SUBSCRIPTION);
    let event = post.json();
    assert!(event["name"] == "ponsonby.test", "unexpected event name");
    let data = event["data"].as_object().expect("missing event data");
    assert!(
        data.len() == 1,
        "event carried fields other than its receipt"
    );
    let receipt = data
        .get("receipt")
        .and_then(Value::as_str)
        .expect("missing event receipt");
    assert!(
        receipt.len() == 16
            && receipt
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid event receipt shape"
    );
    receipt.to_owned()
}

fn require_no_post(receiver: &mut mpsc::Receiver<DuplexStream>) {
    assert!(
        matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "unexpected extra HTTP connection"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn persistent_daemon_delivers_one_signed_event_and_respects_denial() {
    let root = PrivateRoot::create();
    let shared = root.directory("shared");
    let control = root.directory("control");
    let uid = shared
        .metadata()
        .expect("inspect shared fixture directory")
        .uid();
    let event_path = shared.join("event.sock");
    let control_path = control.join("control.sock");
    let (_hook, mut receiver) = HttpHook::capture();
    let (stop, stopped) = oneshot::channel();
    let daemon = tokio::spawn(super::serve(shared, control, uid, async move {
        let _ = stopped.await;
    }));

    timeout(LIMIT, async {
        let (mut reader, mut operator) =
            arm_trial(&mut receiver, &control_path, &event_path, SUBSCRIPTION).await;
        send(&mut reader, b"allow\n").await;
        let post = Post::receive(&mut receiver).await;
        let receipt = verified_receipt(&post);
        post.reply(&json!({})).await;
        let accepted = receive_hex(&mut operator, b"accepted ", 16).await;
        assert!(
            accepted == receipt,
            "private acceptance did not match the signed event"
        );
        drop((reader, operator));
        await_absent(&event_path).await;
        require_no_post(&mut receiver);

        let (mut reader, operator) = arm_trial(
            &mut receiver,
            &control_path,
            &event_path,
            DENIED_SUBSCRIPTION,
        )
        .await;
        send(&mut reader, b"deny\n").await;
        let mut outcome = Vec::new();
        operator
            .take(4097)
            .read_until(b'\n', &mut outcome)
            .await
            .expect("read private denial outcome");
        assert!(
            outcome.len() <= 4096 && !outcome.starts_with(b"accepted "),
            "denied trial reported acceptance"
        );
        await_absent(&event_path).await;
        require_no_post(&mut receiver);
    })
    .await
    .expect("persistent daemon handoff exceeded fixture deadline");

    assert!(
        stop.send(()).is_ok(),
        "daemon stopped before fixture shutdown"
    );
    let outcome = timeout(LIMIT, daemon)
        .await
        .expect("daemon did not stop")
        .expect("daemon task failed");
    assert!(outcome.is_ok(), "daemon did not stop successfully");
    assert!(
        matches!(control_path.symlink_metadata(), Err(error) if error.kind() == ErrorKind::NotFound),
        "daemon shutdown left the control socket"
    );
    require_no_post(&mut receiver);
}

const NOTICE_SUBSCRIPTION: &str = "fictional-notice-subscription";
const ARRIVAL: &str = "ponsonby.inbox.arrived";
const REMINDER: &str = "ponsonby.appointment.reminder";
// 2025-01-02T03:04:05.678Z, with a nonzero millisecond component.
const OCCURRED_MS: u64 = 1_735_787_045_678;
const ARRIVAL_ID: &str = "fictional_inbox-event_01";
const ARRIVAL_REFERENCE: &str = "fictional_inbox-reference_01";
const REMINDER_ID: &str = "fictional_reminder-event_02";
const REMINDER_REFERENCE: &str = "fictional_reminder-reference_02";

async fn open_notify(path: &Path, notice: Value) -> Peer {
    let mut reader = connect_peer(path).await;
    let offer = json!({
        "subscription": NOTICE_SUBSCRIPTION,
        "url": CALLBACK,
        "secret": format!("whsec_{}", STANDARD.encode(SECRET)),
        "notice": notice,
    });
    let data = serde_json::to_vec(&offer).expect("serialize fictional notice offer");
    let length = u32::try_from(data.len()).expect("fictional notice size");
    send(&mut reader, &length.to_be_bytes()).await;
    send(&mut reader, &data).await;
    reader
}

fn notice(kind: &str, event_id: &str, reference: &str) -> Value {
    json!({
        "kind": kind,
        "event_id": event_id,
        "occurred_ms": OCCURRED_MS,
        "reference": reference,
    })
}

async fn read_code(reader: &mut Peer, expected: u8) {
    let actual = reader.read_u8().await.expect("read private notice outcome");
    assert!(actual == expected, "wrong private notice outcome");
}

async fn require_closed(reader: &mut Peer) {
    let mut byte = [0];
    assert!(
        matches!(reader.read(&mut byte).await, Ok(0)),
        "notice transport did not close after its terminal outcome"
    );
}

async fn require_no_connection(receiver: &mut mpsc::Receiver<DuplexStream>) {
    assert!(
        timeout(Duration::from_millis(75), receiver.recv())
            .await
            .is_err(),
        "an unauthorized notice reached the HTTP fixture"
    );
}

async fn check_notify_challenge(
    receiver: &mut mpsc::Receiver<DuplexStream>,
    path: &Path,
    should_echo: bool,
) {
    let mut reader = open_notify(path, Value::Null).await;
    let post = Post::receive(receiver).await;
    verify_signature(&post, NOTICE_SUBSCRIPTION);
    let request = post.json();
    assert!(
        request["type"] == "verification",
        "notice challenge was not a verification callback"
    );
    let challenge = request["challenge"]
        .as_str()
        .filter(|value| !value.is_empty())
        .expect("verification did not carry a challenge");
    assert!(
        timeout(Duration::from_millis(75), reader.read_u8())
            .await
            .is_err(),
        "notice admission finished before the callback supplied its echo"
    );
    let echo = if should_echo { challenge } else { "" };
    post.reply(&json!({"challenge": echo})).await;
    read_code(&mut reader, if should_echo { b'+' } else { b'-' }).await;
    require_closed(&mut reader).await;
}

async fn authorize_notify(
    receiver: &mut mpsc::Receiver<DuplexStream>,
    path: &Path,
    payload: Value,
) -> Peer {
    let mut reader = open_notify(path, payload).await;
    read_code(&mut reader, b'?').await;
    require_no_connection(receiver).await;
    send(&mut reader, b"+").await;
    reader
}

fn verify_notice(post: &Post, kind: &str, event_id: &str, reference: &str) {
    verify_signature(post, NOTICE_SUBSCRIPTION);
    assert!(
        post.header("webhook-id") == event_id,
        "wrong signed notice ID"
    );
    let expected = json!({
        "eventId": event_id,
        "name": kind,
        "timestamp": "2025-01-02T03:04:05.678Z",
        "data": {"reference": reference},
        "cursor": null,
    });
    assert!(
        post.json() == expected,
        "signed notice changed identity, format, timestamp or reference"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn private_notify_socket_verifies_and_delivers_only_authorized_signed_notices() {
    let root = PrivateRoot::create();
    let shared = root.directory("shared");
    let control = root.directory("control");
    let uid = shared.metadata().expect("inspect fixture directory").uid();
    let notify_path = shared.join("notify.sock");
    let event_path = shared.join("event.sock");
    let control_path = control.join("control.sock");
    let (_hook, mut receiver) = HttpHook::capture();
    let (stop, stopped) = oneshot::channel();
    let daemon = tokio::spawn(super::serve(shared, control, uid, async move {
        let _ = stopped.await;
    }));

    timeout(LIMIT, async {
        let (mut trial_reader, operator) =
            arm_trial(&mut receiver, &control_path, &event_path, SUBSCRIPTION).await;
        for path in [&event_path, &notify_path] {
            let metadata = path.symlink_metadata().expect("inspect private socket");
            assert!(
                metadata.file_type().is_socket()
                    && metadata.uid() == uid
                    && metadata.mode() & 0o7777 == 0o600,
                "trial and notification sockets must coexist with private permissions"
            );
        }

        check_notify_challenge(&mut receiver, &notify_path, false).await;
        check_notify_challenge(&mut receiver, &notify_path, true).await;

        let arrival = notice(ARRIVAL, ARRIVAL_ID, ARRIVAL_REFERENCE);
        let mut denied = open_notify(&notify_path, arrival.clone()).await;
        read_code(&mut denied, b'?').await;
        send(&mut denied, b"-").await;
        require_closed(&mut denied).await;
        require_no_connection(&mut receiver).await;

        let mut first_body = None;
        for (status, expected_code) in [
            ("429 Too Many Requests", b'?'),
            ("503 Service Unavailable", b'?'),
            ("202 Accepted", b'+'),
        ] {
            let mut reader = authorize_notify(&mut receiver, &notify_path, arrival.clone()).await;
            let post = Post::receive(&mut receiver).await;
            verify_notice(&post, ARRIVAL, ARRIVAL_ID, ARRIVAL_REFERENCE);
            if let Some(previous) = &first_body {
                assert!(
                    &post.body == previous,
                    "retry changed the signed notice bytes"
                );
            } else {
                first_body = Some(post.body.clone());
            }
            post.reply_with_status(status, &json!({})).await;
            read_code(&mut reader, expected_code).await;
            require_closed(&mut reader).await;
        }

        let reminder = notice(REMINDER, REMINDER_ID, REMINDER_REFERENCE);
        let mut reader = authorize_notify(&mut receiver, &notify_path, reminder).await;
        let post = Post::receive(&mut receiver).await;
        verify_notice(&post, REMINDER, REMINDER_ID, REMINDER_REFERENCE);
        post.reply_with_status("410 Gone", &json!({})).await;
        read_code(&mut reader, b'-').await;
        require_closed(&mut reader).await;

        send(&mut trial_reader, b"deny\n").await;
        drop((trial_reader, operator));
        await_absent(&event_path).await;
        require_no_post(&mut receiver);
    })
    .await
    .expect("notify daemon handoff exceeded fixture deadline");

    assert!(
        stop.send(()).is_ok(),
        "daemon stopped before fixture shutdown"
    );
    let outcome = timeout(LIMIT, daemon)
        .await
        .expect("daemon did not stop")
        .expect("daemon task failed");
    assert!(outcome.is_ok(), "daemon did not stop successfully");
    assert!(
        matches!(notify_path.symlink_metadata(), Err(error) if error.kind() == ErrorKind::NotFound),
        "daemon shutdown left the notice socket"
    );
    require_no_post(&mut receiver);
}

#[tokio::test(flavor = "current_thread")]
async fn private_notify_socket_waits_for_slow_reminder_authorization() {
    let root = PrivateRoot::create();
    let shared = root.directory("shared");
    let control = root.directory("control");
    let uid = shared.metadata().expect("inspect fixture directory").uid();
    let notify_path = shared.join("notify.sock");
    let (_hook, mut receiver) = HttpHook::capture();
    let (stop, stopped) = oneshot::channel();
    let daemon = tokio::spawn(super::serve(shared, control, uid, async move {
        let _ = stopped.await;
    }));

    let mut reader = timeout(LIMIT, async {
        let reminder = notice(REMINDER, REMINDER_ID, REMINDER_REFERENCE);
        let mut reader = open_notify(&notify_path, reminder).await;
        read_code(&mut reader, b'?').await;
        reader
    })
    .await
    .expect("notify socket did not request reminder authorization");

    tokio::select! {
        () = sleep(Duration::from_secs(11)) => {}
        _ = reader.read_u8() => panic!("notify socket ended pending reminder authorization early"),
        _ = receiver.recv() => panic!("reminder reached the webhook before reader authorization"),
    }
    require_no_post(&mut receiver);

    timeout(LIMIT, async {
        send(&mut reader, b"+").await;
        let post = Post::receive(&mut receiver).await;
        verify_notice(&post, REMINDER, REMINDER_ID, REMINDER_REFERENCE);
        post.reply(&json!({})).await;
        read_code(&mut reader, b'+').await;
        require_closed(&mut reader).await;
    })
    .await
    .expect("approved reminder was not delivered after slow authorization");

    assert!(
        stop.send(()).is_ok(),
        "daemon stopped before fixture shutdown"
    );
    let outcome = timeout(LIMIT, daemon)
        .await
        .expect("daemon did not stop")
        .expect("daemon task failed");
    assert!(outcome.is_ok(), "daemon did not stop successfully");
    require_no_post(&mut receiver);
}
