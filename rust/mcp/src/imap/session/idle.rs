// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, Instant};

use imap_next::{
    client::Event,
    imap_types::{
        command::{Command, CommandBody},
        response::{Status, StatusKind},
    },
};

use super::{IO_TIMEOUT, MAX_COMMAND_EVENTS, MessageUnavailable, Reply, Session};

pub(super) const WAIT_LIMIT: Duration = Duration::from_secs(8);

enum Phase {
    AwaitingContinuation { notified: bool },
    Waiting { until: Instant },
    SendingDone,
    AwaitingCompletion,
}

impl Session {
    /// Wait for a hint, then finish IDLE on the same connection. A server may
    /// decline advertised IDLE. The caller verifies mailbox state either way.
    pub(in crate::imap) fn idle(
        &mut self,
        mut on_reply: impl FnMut(Reply) -> Result<bool, MessageUnavailable>,
    ) -> Result<(), MessageUnavailable> {
        let tag = self.next_tag()?;
        let handle = self.client.enqueue_command(Command {
            tag: tag.clone(),
            body: CommandBody::Idle,
        });
        let mut literal_limit = 0;
        if !matches!(
            self.next_event(&mut literal_limit, None)?,
            Event::IdleCommandSent { handle: sent } if sent == handle
        ) {
            return Err(MessageUnavailable);
        }
        let mut phase = Phase::AwaitingContinuation { notified: false };
        for _ in 0..MAX_COMMAND_EVENTS {
            let idle_read_until = match phase {
                Phase::Waiting { until } => Some(until),
                Phase::AwaitingContinuation { .. }
                | Phase::SendingDone
                | Phase::AwaitingCompletion => None,
            };
            let event = self.next_event_before(&mut literal_limit, None, idle_read_until)?;
            let notified = match event {
                Some(Event::IdleAccepted {
                    handle: observed, ..
                }) if observed == handle => {
                    let Phase::AwaitingContinuation { notified } = phase else {
                        return Err(MessageUnavailable);
                    };
                    let deadline = self
                        .stream
                        .sock
                        .deadline()
                        .map_err(|_| MessageUnavailable)?;
                    let now = Instant::now();
                    // Leave time for the tagged DONE reply and the next EXAMINE.
                    let until = (now + WAIT_LIMIT)
                        .min(deadline.checked_sub(IO_TIMEOUT).ok_or(MessageUnavailable)?);
                    phase = Phase::Waiting { until };
                    notified || now >= until
                }
                Some(Event::IdleRejected {
                    handle: observed,
                    status: Status::Tagged(status),
                }) if observed == handle
                    && matches!(phase, Phase::AwaitingContinuation { .. })
                    && status.tag == tag
                    && matches!(status.body.kind, StatusKind::No | StatusKind::Bad) =>
                {
                    on_reply(Reply::Complete(status.body.code))?;
                    return Ok(());
                }
                Some(Event::IdleDoneSent { handle: observed })
                    if observed == handle && matches!(phase, Phase::SendingDone) =>
                {
                    phase = Phase::AwaitingCompletion;
                    continue;
                }
                Some(Event::StatusReceived {
                    status: Status::Tagged(status),
                }) if matches!(phase, Phase::AwaitingCompletion)
                    && status.tag == tag
                    && status.body.kind == StatusKind::Ok =>
                {
                    on_reply(Reply::Complete(status.body.code))?;
                    return Ok(());
                }
                Some(Event::StatusReceived {
                    status: Status::Untagged(status),
                }) if status.kind == StatusKind::Ok => on_reply(Reply::Untagged(status.code))?,
                Some(Event::DataReceived { data }) => on_reply(Reply::Data(data))?,
                None if matches!(phase, Phase::Waiting { .. }) => true,
                _ => return Err(MessageUnavailable),
            };
            match &mut phase {
                Phase::AwaitingContinuation { notified: pending } => *pending |= notified,
                Phase::Waiting { .. } if notified => {
                    if self.client.set_idle_done() != Some(handle) {
                        return Err(MessageUnavailable);
                    }
                    phase = Phase::SendingDone;
                }
                Phase::Waiting { .. } | Phase::SendingDone | Phase::AwaitingCompletion => {}
            }
        }
        Err(MessageUnavailable)
    }
}
