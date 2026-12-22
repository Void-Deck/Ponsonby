// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PROBE_BUDGET: Duration = Duration::from_millis(2_250);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const REQUEST_LIMIT: usize = 4_096;

struct Endpoint {
    role: &'static str,
    method: &'static str,
    target: &'static str,
    status: &'static str,
    body: &'static str,
}

const MCP: Endpoint = Endpoint {
    role: "mcp",
    method: "GET",
    target: "/healthz",
    status: "200 OK",
    body: r#"{"status":"ok"}"#,
};

const SIGN_IN: Endpoint = Endpoint {
    role: "sign-in",
    method: "POST",
    target: "/revoke",
    status: "401 Unauthorized",
    body: r#"{"error":"invalid_client"}"#,
};

struct Reply<'a> {
    status: &'a str,
    body: &'a str,
    content_length: usize,
    close_after_body: bool,
}

impl<'a> Reply<'a> {
    fn complete(status: &'a str, body: &'a str) -> Self {
        Self {
            status,
            body,
            content_length: body.len(),
            close_after_body: true,
        }
    }
}

struct SocketDirectory(PathBuf);

impl SocketDirectory {
    fn create() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

        // Keep the path short enough for the Unix socket address on both platforms.
        for _ in 0..32 {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = Path::new("/tmp").join(format!("ponsonby-probe-{}-{id}", process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => panic!("could not create the disposable socket directory"),
            }
        }
        panic!("could not allocate a unique socket directory");
    }

    fn socket(&self) -> PathBuf {
        self.0.join("http")
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.socket());
        let _ = fs::remove_dir(&self.0);
    }
}

struct ProbeChild {
    process: Child,
    stdout: UnixStream,
    stderr: UnixStream,
}

impl ProbeChild {
    fn spawn(endpoint: &Endpoint, socket: &Path) -> Self {
        let (stdout, stdout_writer) = output_channel();
        let (stderr, stderr_writer) = output_channel();
        let process = Command::new(env!("CARGO_BIN_EXE_probe-http"))
            .args([endpoint.role, "--socket"])
            .arg(socket)
            .stdin(Stdio::null())
            .stdout(stdout_writer)
            .stderr(stderr_writer)
            .spawn()
            .expect("could not start the Cargo-built probe");
        Self {
            process,
            stdout,
            stderr,
        }
    }

    fn finish(&mut self, deadline: Instant) -> ExitStatus {
        poll_until(deadline, "probe did not exit within the deadline", || {
            let status = self.process.try_wait().expect("could not poll the probe");
            require_silence(&mut self.stdout, "stdout");
            require_silence(&mut self.stderr, "stderr");
            status
        })
    }
}

impl Drop for ProbeChild {
    fn drop(&mut self) {
        if !matches!(self.process.try_wait(), Ok(Some(_))) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

fn output_channel() -> (UnixStream, Stdio) {
    // Nonblocking reads need neither EOF from inherited writers nor a drain buffer.
    let (reader, writer) = UnixStream::pair().expect("could not capture probe output");
    reader
        .set_nonblocking(true)
        .expect("could not prepare probe output capture");
    (reader, Stdio::from(OwnedFd::from(writer)))
}

fn require_silence(stream: &mut UnixStream, name: &str) {
    match stream.read(&mut [0]) {
        Ok(0) => (),
        Err(error) if error.kind() == ErrorKind::WouldBlock => (),
        Ok(_) => panic!("probe wrote to {name}"),
        Err(_) => panic!("could not check probe {name}"),
    }
}

fn poll_until<T>(deadline: Instant, timeout: &str, mut poll: impl FnMut() -> Option<T>) -> T {
    while Instant::now() < deadline {
        if let Some(value) = poll() {
            return value;
        }
        thread::sleep(POLL_INTERVAL);
    }
    panic!("{timeout}");
}

fn require_empty_request(stream: &mut UnixStream, endpoint: &Endpoint, deadline: Instant) {
    let mut received = Vec::new();
    let mut chunk = [0; 512];
    let headers = loop {
        stream
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .expect("could not set the request read deadline");
        let count = stream.read(&mut chunk).expect("could not read the request");
        assert!(count > 0, "probe closed before sending the request headers");
        received.extend_from_slice(&chunk[..count]);
        assert!(
            received.len() <= REQUEST_LIMIT,
            "request exceeds fixture limit"
        );
        if let Some(end) = received.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            assert!(received.len() == end + 4, "request contained extra bytes");
            break std::str::from_utf8(&received[..end]).expect("request headers were not UTF-8");
        }
    };

    let mut lines = headers.split("\r\n");
    let mut request_line = lines.next().expect("request line missing").split(' ');
    assert!(
        request_line.next() == Some(endpoint.method),
        "unexpected request method"
    );
    assert!(
        request_line.next() == Some(endpoint.target),
        "unexpected request target"
    );
    assert!(
        matches!(request_line.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "unexpected request protocol"
    );
    assert!(
        request_line.next().is_none(),
        "unexpected request line suffix"
    );
    for line in lines {
        let (name, value) = line.split_once(':').expect("malformed request header");
        let name = name.trim();
        assert!(
            !["Authorization", "Proxy-Authorization", "Cookie", "Cookie2"]
                .iter()
                .any(|credential_header| name.eq_ignore_ascii_case(credential_header)),
            "probe sent a credential header"
        );
        assert!(
            !name.eq_ignore_ascii_case("Transfer-Encoding"),
            "probe framed a request body"
        );
        if name.eq_ignore_ascii_case("Content-Length") {
            assert!(
                value.trim().parse::<u64>() == Ok(0),
                "probe declared a nonempty request body"
            );
        }
    }
}

fn probe_with_reply(endpoint: &Endpoint, reply: Reply<'_>) -> ExitStatus {
    let fixture = SocketDirectory::create();
    let socket = fixture.socket();
    let listener = UnixListener::bind(&socket).expect("could not bind the fixture socket");
    listener
        .set_nonblocking(true)
        .expect("could not prepare the fixture listener");
    let deadline = Instant::now() + PROBE_BUDGET;
    let mut child = ProbeChild::spawn(endpoint, &socket);
    let mut stream =
        poll_until(
            deadline,
            "probe did not connect to the Unix peer",
            || match listener.accept() {
                Ok((stream, _)) => Some(stream),
                Err(error) if error.kind() == ErrorKind::WouldBlock => None,
                Err(_) => panic!("could not accept the probe connection"),
            },
        );
    stream
        .set_nonblocking(false)
        .expect("could not prepare the fixture stream");
    require_empty_request(&mut stream, endpoint, deadline);

    stream
        .set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))
        .expect("could not set the response write deadline");
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        reply.status, reply.content_length, reply.body
    );
    stream
        .write_all(response.as_bytes())
        .expect("could not send the fixture response");
    if reply.close_after_body {
        match stream.shutdown(Shutdown::Write) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::NotConnected => (),
            Err(_) => panic!("could not finish the fixture response"),
        }
    }

    let status = child.finish(deadline);
    stream
        .set_nonblocking(true)
        .expect("could not prepare the final request check");
    match stream.read(&mut [0]) {
        Ok(0) => (),
        Err(error) if error.kind() == ErrorKind::ConnectionReset => (),
        _ => panic!("unexpected bytes or open connection after the probe exited"),
    }
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock),
        "probe opened a second connection"
    );
    status
}

fn require_refusal(status: ExitStatus, scenario: &str) {
    assert!(
        status.code().is_some_and(|code| code != 0),
        "probe did not exit normally with a failure for {scenario}"
    );
}

#[test]
fn accepts_exact_responses_on_the_expected_credentialless_endpoints() {
    for endpoint in [&MCP, &SIGN_IN] {
        let status = probe_with_reply(endpoint, Reply::complete(endpoint.status, endpoint.body));
        assert!(
            status.success(),
            "probe rejected the expected {} response",
            endpoint.role
        );
    }
}

#[test]
fn rejects_wrong_status_even_with_the_expected_body() {
    for (endpoint, status) in [(&MCP, SIGN_IN.status), (&SIGN_IN, MCP.status)] {
        require_refusal(
            probe_with_reply(endpoint, Reply::complete(status, endpoint.body)),
            "wrong response status",
        );
    }
}

#[test]
fn rejects_the_wrong_sign_in_error() {
    require_refusal(
        probe_with_reply(
            &SIGN_IN,
            Reply::complete(SIGN_IN.status, r#"{"error":"invalid_grant"}"#),
        ),
        "the wrong sign-in error",
    );
}

#[test]
fn rejects_extra_response_body_bytes() {
    for endpoint in [&MCP, &SIGN_IN] {
        let body = format!("{}\n", endpoint.body);
        require_refusal(
            probe_with_reply(endpoint, Reply::complete(endpoint.status, &body)),
            "extra response body bytes",
        );
    }
}

#[test]
fn rejects_malformed_json() {
    require_refusal(
        probe_with_reply(&MCP, Reply::complete(MCP.status, r#"{"status":"ok",}"#)),
        "malformed JSON",
    );
}

#[test]
fn rejects_eof_before_the_declared_end_of_the_body() {
    let reply = Reply {
        content_length: MCP.body.len() + 1,
        ..Reply::complete(MCP.status, MCP.body)
    };
    require_refusal(probe_with_reply(&MCP, reply), "a truncated response");
}

#[test]
fn rejects_an_absent_peer() {
    let fixture = SocketDirectory::create();
    let deadline = Instant::now() + PROBE_BUDGET;
    let mut child = ProbeChild::spawn(&SIGN_IN, &fixture.socket());
    require_refusal(child.finish(deadline), "an absent peer");
}

#[test]
fn rejects_a_stalled_body_within_the_probe_deadline() {
    let reply = Reply {
        body: r#"{"status":"ok""#,
        close_after_body: false,
        ..Reply::complete(MCP.status, MCP.body)
    };
    require_refusal(probe_with_reply(&MCP, reply), "a stalled response body");
}
