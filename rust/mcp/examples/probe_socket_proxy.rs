// SPDX-License-Identifier: AGPL-3.0-only

//! Run inside a disposable, network-isolated socket proxy image.
//! The path must be absent in the fixture's writable private tmpfs.
//! Use `--check-arguments` in a separate container without a running proxy.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const READY_WINDOW: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(15);
const STARTUP_ERROR: &[u8] = b"The private HTTP proxy could not start.\n";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let result = match (args.next(), args.next()) {
        (Some(argument), None) if argument == "--check-arguments" => {
            check_arguments();
            Ok("Socket arguments verified.")
        }
        (Some(argument), None) if Path::new(&argument).is_absolute() => {
            probe(Path::new(&argument)).map(|()| "Socket proxy verified.")
        }
        _ => Err("Pass one absolute fixture socket path or --check-arguments."),
    };
    match result {
        Ok(receipt) => {
            println!("{receipt}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn check_arguments() {
    for (case, args) in [
        ("missing", &[][..]),
        ("empty", &[""][..]),
        ("relative", &["private fixture.sock"][..]),
        (
            "extra",
            &["/private-fixture/first.sock", "/private-fixture/extra.sock"][..],
        ),
    ] {
        assert_refused(case, args.iter().copied());
    }
    let relative = OsString::from_vec(b"private-fixture-\xff.sock".to_vec());
    assert_refused("relative OS-native path", [relative]);
}

fn assert_refused(case: &str, args: impl IntoIterator<Item = impl AsRef<OsStr>>) {
    let available = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 8080))
        .expect("the fixture must be able to bind the proxy's wildcard address");
    drop(available);

    let mut child = Command::new("/opt/ponsonby/socket-proxy")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn socket proxy");

    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().expect("check socket proxy exit").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().expect("reap socket proxy");
            panic!("{case} invocation did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child
        .wait_with_output()
        .expect("collect socket proxy output");
    assert_eq!(output.status.code(), Some(1), "{case} exit status");
    assert!(output.stdout.is_empty(), "{case} wrote to stdout");
    assert!(
        output.stderr == STARTUP_ERROR,
        "{case} wrote unexpected stderr"
    );
}

fn probe(path: &Path) -> Result<(), &'static str> {
    if !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound) {
        return Err("The synthetic socket path was not absent.");
    }
    let missing_target = connect()?;
    if !closed(missing_target) {
        return Err("The connection without a Unix peer did not close.");
    }

    let listener = UnixListener::bind(path).map_err(|_| "Could not bind the Unix peer.")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "Could not bound Unix accept.")?;
    let initial = socket_metadata(path)?;

    let (mut tcp, mut unix) = peers(&listener)?;
    exchange(
        &mut tcp,
        &mut unix,
        b"\0\xfffirst\r\n",
        b"\x80\0first reply",
    )?;
    tcp.shutdown(Shutdown::Write)
        .map_err(|_| "Could not finish the first TCP write.")?;
    if !closed(unix) {
        return Err("The first Unix stream did not close with exact request bytes.");
    }
    drop(tcp);

    let (mut tcp, mut unix) = peers(&listener)?;
    exchange(
        &mut tcp,
        &mut unix,
        b"second\0\xfe",
        b"second reply\n\0\xff",
    )?;
    unix.shutdown(Shutdown::Write)
        .map_err(|_| "Could not finish the second Unix write.")?;
    if !closed(tcp) {
        return Err("The second TCP stream did not close with exact response bytes.");
    }
    let current = socket_metadata(path)?;
    if current != initial {
        return Err("The synthetic socket identity or permissions changed.");
    }
    Ok(())
}

fn connect() -> Result<TcpStream, &'static str> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    let deadline = Instant::now() + READY_WINDOW;
    loop {
        match TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(IO_TIMEOUT))
                    .map_err(|_| "Could not bound TCP reads.")?;
                stream
                    .set_write_timeout(Some(IO_TIMEOUT))
                    .map_err(|_| "Could not bound TCP writes.")?;
                return Ok(stream);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                thread::sleep(POLL_INTERVAL);
            }
            Err(_) => return Err("Could not connect to the loopback proxy."),
        }
    }
}

fn peers(listener: &UnixListener) -> Result<(TcpStream, UnixStream), &'static str> {
    let tcp = connect()?;
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((unix, _)) => {
                unix.set_nonblocking(false)
                    .map_err(|_| "Could not configure the Unix stream.")?;
                unix.set_read_timeout(Some(IO_TIMEOUT))
                    .map_err(|_| "Could not bound Unix reads.")?;
                unix.set_write_timeout(Some(IO_TIMEOUT))
                    .map_err(|_| "Could not bound Unix writes.")?;
                return Ok((tcp, unix));
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(POLL_INTERVAL);
            }
            Err(_) => return Err("No fresh connection reached the Unix peer."),
        }
    }
}

fn exchange(
    tcp: &mut TcpStream,
    unix: &mut UnixStream,
    request: &[u8],
    response: &[u8],
) -> Result<(), &'static str> {
    tcp.write_all(request)
        .map_err(|_| "The TCP request write failed.")?;
    let mut received = vec![0; request.len()];
    unix.read_exact(&mut received)
        .map_err(|_| "The Unix request read failed.")?;
    if received != request {
        return Err("The proxy changed the request bytes.");
    }
    unix.write_all(response)
        .map_err(|_| "The Unix response write failed.")?;
    received.resize(response.len(), 0);
    tcp.read_exact(&mut received)
        .map_err(|_| "The TCP response read failed.")?;
    if received != response {
        return Err("The proxy changed the response bytes.");
    }
    Ok(())
}

fn closed(mut stream: impl Read) -> bool {
    match stream.read(&mut [0]) {
        Ok(count) => count == 0,
        Err(error) => matches!(
            error.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
        ),
    }
}

fn socket_metadata(path: &Path) -> Result<(u64, u64, u32, u32, u32), &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "The synthetic socket disappeared.")?;
    if !metadata.file_type().is_socket() {
        return Err("The synthetic socket was replaced by a different file type.");
    }
    Ok((
        metadata.dev(),
        metadata.ino(),
        metadata.mode(),
        metadata.uid(),
        metadata.gid(),
    ))
}
