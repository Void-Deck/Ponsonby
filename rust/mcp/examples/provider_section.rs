// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, StdinLock, StdoutLock, Write};
use std::num::NonZeroU32;
use std::process::ExitCode;

use ponsonby_mcp::mail_read::{InboxSection, MessageKey, SectionResponse, Selection, read_section};

const MAX_SECTION_REPLY: u64 = 65_537;

// Each identity record is two nonzero decimal u32 values followed by a newline.
fn read_key(input: &mut StdinLock<'_>) -> Option<MessageKey> {
    let mut line = Vec::new();
    input.take(22).read_until(b'\n', &mut line).ok()?;
    let line = std::str::from_utf8(&line).ok()?.strip_suffix('\n')?;
    let (uid_validity, uid) = line.split_once(' ')?;
    Some(MessageKey {
        uid_validity: uid_validity.parse().ok()?,
        uid: uid.parse().ok()?,
    })
}

struct ImapBridge<'a> {
    input: StdinLock<'a>,
    output: StdoutLock<'a>,
    selection: Selection,
}

impl InboxSection for ImapBridge<'_> {
    fn selection(&self) -> Option<Selection> {
        Some(self.selection)
    }

    fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
        writeln!(self.output, "PEEK {uid} {max_bytes}").ok()?;
        self.output.flush().ok()?;
        let key = read_key(&mut self.input)?;
        let mut bytes = Vec::new();
        self.input
            .by_ref()
            .take(MAX_SECTION_REPLY + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_SECTION_REPLY {
            return None;
        }
        Some(SectionResponse { key, bytes })
    }
}

fn run() -> Option<()> {
    let mut input = io::stdin().lock();
    let target = read_key(&mut input)?;
    // The driver has already confirmed EXAMINE succeeded on this exact UIDVALIDITY.
    let mut inbox = ImapBridge {
        input,
        output: io::stdout().lock(),
        selection: Selection {
            uid_validity: target.uid_validity,
            read_only: true,
        },
    };
    let stale_validity = if target.uid_validity == NonZeroU32::MIN {
        NonZeroU32::new(2)?
    } else {
        NonZeroU32::MIN
    };
    let stale = MessageKey {
        uid_validity: stale_validity,
        uid: target.uid,
    };
    if read_section(&mut inbox, stale, || true).is_ok() {
        return None;
    }

    let bytes = read_section(&mut inbox, target, || true).ok()?;
    inbox.output.write_all(b"OK\n").ok()?;
    inbox.output.write_all(&bytes).ok()?;
    inbox.output.flush().ok()?;
    Some(())
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
