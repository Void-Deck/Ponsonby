// SPDX-License-Identifier: AGPL-3.0-only

//! Only the isolated delivery container can connect to an HTTPS callback.

use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    runtime::Handle,
    time::timeout,
};

use super::{
    Endpoint,
    storage::{Pending, Subscription},
};
use crate::http::trial_callback::notification::{Change, Dispatch, Kind, MAX_FRAME, Notice};

const WAIT: Duration = Duration::from_secs(8);

impl Endpoint {
    async fn connect_sender(&self, delivery: Dispatch) -> Option<UnixStream> {
        let broker = self.trial.broker.as_ref()?;
        let path = broker.sender()?;
        let mut stream = UnixStream::connect(&path).await.ok()?;
        if stream.peer_cred().ok()?.uid() != broker.uid() || broker.sender()? != path {
            return None;
        }
        let bytes = serde_json::to_vec(&delivery).ok()?;
        if bytes.len() > MAX_FRAME {
            return None;
        }
        stream.write_u32(bytes.len().try_into().ok()?).await.ok()?;
        stream.write_all(&bytes).await.ok()?;
        Some(stream)
    }

    pub(super) fn verify_callback(&self, id: &str, url: &str, secret: &str) -> bool {
        Handle::current().block_on(async {
            matches!(
                timeout(WAIT, async {
                    let mut socket = self
                        .connect_sender(Dispatch {
                            subscription: id.into(),
                            url: url.into(),
                            secret: secret.into(),
                            notice: None,
                        })
                        .await?;
                    socket.read_u8().await.ok()
                })
                .await,
                Ok(Some(b'+'))
            )
        })
    }

    pub(super) fn prepare_delivery(
        &self,
        id: &str,
        sub: &Subscription,
        pending: &Pending,
    ) -> Option<UnixStream> {
        Handle::current().block_on(async {
            timeout(Duration::from_secs(2), async {
                let kind = sub.filter.kind();
                // A retry derives the same names from the two durable snapshots.
                let changed_fields = match (kind, pending.change) {
                    (Kind::AppointmentChange, Some(Change::Revised)) => pending
                        .fingerprint
                        .as_ref()
                        .zip(
                            sub.baseline
                                .as_ref()
                                .and_then(|snapshot| snapshot.get(&pending.reference)),
                        )
                        .and_then(|(current, previous)| {
                            current.changed_appointment_fields(previous)
                        }),
                    _ => None,
                };
                let notice = Notice {
                    kind,
                    change: pending.change,
                    changed_fields,
                    reference: pending.reference.clone(),
                    event_id: pending.id.clone(),
                    occurred_ms: pending.occurred_ms,
                };
                if !notice.has_valid_change() {
                    return None;
                }
                let mut socket = self
                    .connect_sender(Dispatch {
                        subscription: id.into(),
                        url: sub.url.clone(),
                        secret: sub.secret.clone(),
                        notice: Some(notice),
                    })
                    .await?;
                if socket.read_u8().await.ok()? != b'?' {
                    return None;
                }
                socket.writable().await.ok()?;
                Some(socket)
            })
            .await
            .ok()?
        })
    }
}

pub(super) fn outcome(socket: &mut UnixStream) -> Option<u8> {
    Handle::current().block_on(async { timeout(WAIT, socket.read_u8()).await.ok()?.ok() })
}
