// SPDX-License-Identifier: AGPL-3.0-only

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, SecondsFormat};
use ponsonby_mcp::http::trial_callback::notification::{Dispatch, MAX_FRAME};
use rustls::RootCertStore;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

use super::Webhook;

pub(super) async fn handle(mut peer: UnixStream, roots: Arc<RootCertStore>) {
    let _ = timeout(Duration::from_secs(10), async {
        let status = exchange(&mut peer, roots).await?;
        peer.write_u8(status).await.ok()
    })
    .await;
}

fn opaque(value: &str) -> bool {
    (16..=2048).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

async fn exchange(peer: &mut UnixStream, roots: Arc<RootCertStore>) -> Option<u8> {
    let size = peer.read_u32().await.ok()? as usize;
    if size > MAX_FRAME {
        return None;
    }
    let mut bytes = vec![0; size];
    peer.read_exact(&mut bytes).await.ok()?;
    let dispatch: Dispatch = serde_json::from_slice(&bytes).ok()?;
    if !opaque(&dispatch.subscription) {
        return None;
    }
    let callback = Webhook::new(
        &dispatch.url,
        &dispatch.secret,
        &dispatch.subscription,
        roots,
    )?;
    let Some(notice) = dispatch.notice else {
        return Some(if callback.verify().await { b'+' } else { b'-' });
    };
    if !opaque(&notice.reference) || !opaque(&notice.event_id) {
        return None;
    }
    let timestamp = DateTime::from_timestamp_millis(notice.occurred_ms)?
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    let body = json!({"eventId":notice.event_id,"name":notice.kind,"timestamp":timestamp,
        "data":{"reference":notice.reference},"cursor":null});
    // A frame alone cannot release an event. The reader must still hold
    // authority when it admits this exact attempt on this connection.
    peer.write_u8(b'?').await.ok()?;
    if peer.read_u8().await.ok()? != b'+' {
        return None;
    }
    Some(match callback.notify(&notice.event_id, &body).await {
        Some(200..=299) => b'+',
        Some(408 | 425 | 429 | 500..=599) | None => b'?',
        _ => b'-',
    })
}
