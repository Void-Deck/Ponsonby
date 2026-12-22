// SPDX-License-Identifier: AGPL-3.0-only

//! Hyper can normalize a response carrying both Content-Length and
//! Transfer-Encoding. Check the original fields with its HTTP/1 parser
//! before handing the last header bytes to Hyper. Never decode a body here.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_HEAD: usize = 16_384;
const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;

/// Require HTTP 200 and reject ambiguous framing before normalization.
pub struct CheckedResponse<T> {
    stream: T,
    head: Option<Vec<u8>>,
}

impl<T> CheckedResponse<T> {
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            head: Some(Vec::new()),
        }
    }
}

fn complete(head: &mut Vec<u8>, incoming: &[u8]) -> io::Result<bool> {
    let count = incoming.len().min(MAX_HEAD - head.len());
    head.extend_from_slice(&incoming[..count]);
    if incoming[..count].contains(&b'\n') {
        let mut headers = [httparse::EMPTY_HEADER; 100];
        let mut response = httparse::Response::new(&mut headers);
        if response.parse(head).map_err(|_| INVALID)?.is_complete() {
            if response.code != Some(200) {
                return Err(INVALID.into());
            }
            // One length or one transfer coding, never both. Hyper checks
            // the field syntax and enforces the selected framing.
            let framing = response.headers.iter().filter(|field| {
                field.name.eq_ignore_ascii_case("content-length")
                    || field.name.eq_ignore_ascii_case("transfer-encoding")
            });
            if framing.count() > 1 {
                return Err(INVALID.into());
            }
            return Ok(true);
        }
    }
    if head.len() == MAX_HEAD || incoming.is_empty() {
        return Err(INVALID.into());
    }
    Ok(false)
}

impl<T: AsyncRead + Unpin> AsyncRead for CheckedResponse<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let Some(head) = &mut this.head else {
            return Pin::new(&mut this.stream).poll_read(cx, output);
        };
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut chunk = ReadBuf::new(output.initialize_unfilled());
        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut chunk))?;
        let bytes = chunk.filled();
        if complete(head, bytes)? {
            this.head = None;
        }
        let count = bytes.len();
        output.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CheckedResponse<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
