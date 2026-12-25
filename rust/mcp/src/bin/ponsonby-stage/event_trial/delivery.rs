// SPDX-License-Identifier: AGPL-3.0-only

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, SecondsFormat};
use ponsonby_mcp::http::trial_callback::notification::{Dispatch, Kind, MAX_FRAME, Notice};
use rustls::RootCertStore;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

use super::Webhook;

pub(super) async fn handle(mut peer: UnixStream, roots: Arc<RootCertStore>) {
    let Ok(Some(dispatch)) = timeout(Duration::from_secs(2), receive(&mut peer)).await else {
        return;
    };
    if let Some(status) = exchange(&mut peer, roots, dispatch).await {
        let _ = timeout(Duration::from_secs(2), peer.write_u8(status)).await;
    }
}

fn opaque(value: &str) -> bool {
    (16..=2048).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

async fn receive(peer: &mut UnixStream) -> Option<Dispatch> {
    let size = peer.read_u32().await.ok()? as usize;
    if size > MAX_FRAME {
        return None;
    }
    let mut bytes = vec![0; size];
    peer.read_exact(&mut bytes).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn notification_body(notice: &Notice) -> Option<serde_json::Value> {
    if !opaque(&notice.reference) || !opaque(&notice.event_id) {
        return None;
    }
    let timestamp = DateTime::from_timestamp_millis(notice.occurred_ms)?
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    let data = match (notice.kind, notice.change) {
        (Kind::TaskChange | Kind::AppointmentChange, Some(change)) => {
            json!({"reference":notice.reference, "change":change})
        }
        (Kind::Arrival | Kind::Reminder, None) => json!({"reference":notice.reference}),
        _ => return None,
    };
    Some(
        json!({"eventId":notice.event_id,"name":notice.kind,"timestamp":timestamp,
        "data":data,"cursor":null}),
    )
}

async fn exchange(
    peer: &mut UnixStream,
    roots: Arc<RootCertStore>,
    dispatch: Dispatch,
) -> Option<u8> {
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
    let body = notification_body(&notice)?;
    // A frame alone cannot release an event. The reader must still hold
    // authority when it admits this exact attempt on this connection.
    // A complete calendar recheck can use five sequential 15-second
    // provider reads. It must not consume the separate HTTPS deadline.
    let approval_limit = match notice.kind {
        Kind::Arrival => Duration::from_secs(10),
        Kind::Reminder | Kind::AppointmentChange | Kind::TaskChange => Duration::from_secs(90),
    };
    let authorize = async {
        peer.write_u8(b'?').await.ok()?;
        peer.read_u8().await.ok()
    };
    if timeout(approval_limit, authorize).await.ok()?? != b'+' {
        return None;
    }
    Some(match callback.notify(&notice.event_id, &body).await {
        Some(200..=299) => b'+',
        Some(408 | 425 | 429 | 500..=599) | None => b'?',
        _ => b'-',
    })
}
