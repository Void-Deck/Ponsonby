// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded byte streams for the private HTTP proxies and Mailcow link.
//! Each service receives only the directory for its own role.

mod mail_link;
pub use mail_link::MailcowLink;

use std::{
    ffi::OsString,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream, UnixStream},
    task::JoinSet,
    time::{Instant, Sleep, sleep, timeout},
};

const MAX_CONNECTIONS: usize = 128;
const IDLE: Duration = Duration::from_secs(30);

/// Validate the sole argument before binding a TCP listener.
/// Preserve native path bytes and never include an argument in an error.
pub fn target_path(args: impl IntoIterator<Item = OsString>) -> Option<PathBuf> {
    let mut args = args.into_iter();
    let target = PathBuf::from(args.next()?);
    (target.is_absolute() && args.next().is_none()).then_some(target)
}

/// Accept clients until shutdown. Each connection resolves the same fixed
/// path anew, so a reader restart does not require restarting the proxy.
pub async fn serve(
    listener: TcpListener,
    target: &Path,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    serve_incoming(listener, target, shutdown).await
}

trait Incoming {
    async fn accept(&self) -> io::Result<TcpStream>;
}

impl Incoming for TcpListener {
    async fn accept(&self) -> io::Result<TcpStream> {
        TcpListener::accept(self).await.map(|(stream, _)| stream)
    }
}

// Linux accept(2) can return the next client's pending network error.
// A failed client must not end unrelated connections on this listener.
fn retry_accept(error: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, WouldBlock};
    let transient = matches!(
        error.kind(),
        Interrupted | WouldBlock | ConnectionAborted | ConnectionReset
    );
    #[cfg(target_os = "linux")]
    let transient = transient
        || matches!(
            error.raw_os_error(),
            Some(
                libc::ENETDOWN
                    | libc::EPROTO
                    | libc::ENOPROTOOPT
                    | libc::EHOSTDOWN
                    | libc::ENONET
                    | libc::EHOSTUNREACH
                    | libc::EOPNOTSUPP
                    | libc::ENETUNREACH
            )
        );
    transient
}

async fn serve_incoming(
    listener: impl Incoming,
    target: &Path,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    if !target.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute socket path",
        ));
    }
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            Some(finished) = connections.join_next(), if !connections.is_empty() => {
                if finished.is_err() {
                    break Err(io::Error::other("proxy worker failed"));
                }
            }
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    if connections.len() < MAX_CONNECTIONS {
                        let path = target.to_owned();
                        connections.spawn(async move { forward(stream, &path).await });
                    }
                }
                Err(error) if retry_accept(&error) => tokio::task::yield_now().await,
                Err(error) => break Err(error),
            }
        }
    };
    drop(listener);
    connections.shutdown().await;
    result
}

async fn forward(stream: TcpStream, target: &Path) {
    let Ok(Ok(upstream)) = timeout(IDLE, UnixStream::connect(target)).await else {
        return;
    };
    // A failed pair ends here. Never replay a partially forwarded request.
    let _ = copy_bidirectional(&mut Peer::new(stream), &mut Peer::new(upstream)).await;
}

// Track inactivity on each socket. Waiting on the peer in the other
// direction must not cancel a healthy one-way transfer.
struct Peer<S> {
    stream: S,
    idle: Pin<Box<Sleep>>,
    write_pending: bool,
}

impl<S> Peer<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            idle: Box::pin(sleep(IDLE)),
            write_pending: false,
        }
    }

    #[cfg(test)]
    fn idle_deadline(&self) -> Instant {
        self.idle.deadline()
    }

    fn refresh_idle(&mut self) {
        self.idle.as_mut().reset(Instant::now() + IDLE);
    }

    fn waiting<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        self.idle
            .as_mut()
            .poll(cx)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Peer<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.stream).poll_read(cx, buf) {
            Poll::Pending => self.waiting(cx),
            Poll::Ready(result) => {
                if buf.filled().len() > before {
                    self.refresh_idle();
                }
                Poll::Ready(result)
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Peer<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Ponsonby starts a new interval when a write is submitted.
        // A blocked peer gets that interval once, even on repeated wakeups.
        if !buf.is_empty() && !self.write_pending {
            self.refresh_idle();
            self.write_pending = true;
        }
        match Pin::new(&mut self.stream).poll_write(cx, buf) {
            Poll::Pending => self.waiting(cx),
            Poll::Ready(result) => {
                self.write_pending = false;
                if result.as_ref().is_ok_and(|n| *n > 0) {
                    self.refresh_idle();
                }
                Poll::Ready(result)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.stream).poll_flush(cx) {
            Poll::Pending => self.waiting(cx),
            ready => ready,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.stream).poll_shutdown(cx) {
            Poll::Pending => self.waiting(cx),
            ready => ready,
        }
    }
}

#[cfg(test)]
mod tests;
