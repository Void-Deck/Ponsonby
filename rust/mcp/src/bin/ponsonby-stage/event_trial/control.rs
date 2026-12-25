// SPDX-License-Identifier: AGPL-3.0-only

//! Private terminal protocol. Only operator-facing codes cross this boundary.
//! Callback addresses and signing secrets stay in the delivery process.

use std::time::Duration;

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::oneshot,
    time::{Instant, timeout},
};

use super::{confirm, operator_confirmation, print_private, random_hex, read_frame};

const DISCONNECTED: &str =
    "The event trial ended without a confirmed result. Do not retry automatically.";
const REFUSED: &str = "The operator did not confirm delivery.";

pub(super) fn require_terminal() -> Result<(), &'static str> {
    use std::io::{self, IsTerminal};
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        Ok(())
    } else {
        Err("the event trial needs an interactive terminal")
    }
}

pub(super) async fn send(
    peer: &mut BufReader<UnixStream>,
    kind: &str,
    code: &str,
) -> Result<(), &'static str> {
    peer.get_mut()
        .write_all(format!("{kind} {code}\n").as_bytes())
        .await
        .map_err(|_| DISCONNECTED)
}

pub(super) async fn authorize(
    reader: &mut BufReader<UnixStream>,
    deadline: Instant,
    operator: &mut BufReader<UnixStream>,
) -> Result<(), &'static str> {
    // Keep the reader's armed/withdrawal/final-authorization sequence in
    // one place. Neither an idle nor a disconnected client can arm a send.
    let (armed, wait_for_reader) = oneshot::channel();
    let (decision, confirmation) = oneshot::channel();
    let approval = confirm(reader, deadline, || {
        armed.send(()).map_err(|_| REFUSED)?;
        Ok(confirmation)
    });
    let watch_operator = async {
        tokio::select! {
            biased;
            _ = operator.fill_buf() => return Err(REFUSED),
            armed = wait_for_reader => armed.map_err(|_| REFUSED)?,
        }
        let challenge = random_hex::<3>().ok_or(REFUSED)?;
        send(operator, "confirm", &challenge).await?;
        let answer = read_frame(operator, 7).await.ok_or(REFUSED)?;
        if answer != challenge.as_bytes() || !operator.buffer().is_empty() {
            return Err(REFUSED);
        }
        decision.send(true).map_err(|_| REFUSED)?;
        // A confirmation is necessary but the reader still has to allow
        // this send. Abandon it on EOF or unsolicited input until then.
        let _ = operator.fill_buf().await;
        Err(REFUSED)
    };
    let result = tokio::select! {
        biased;
        result = watch_operator => result,
        result = approval => result,
    };
    if result.is_err() {
        // Refuse immediately. On Linux, dropping a socket with an unread
        // arming frame can reset the peer. Discard at most one in-flight
        // reply after closing the command channel. It cannot authorize.
        let _ = reader.get_mut().shutdown().await;
        let _ = timeout(Duration::from_millis(100), read_frame(reader, 6)).await;
    }
    result
}

async fn code_line(
    peer: &mut BufReader<UnixStream>,
    length: usize,
) -> Result<(String, String), &'static str> {
    let bytes = read_frame(peer, 48).await.ok_or(DISCONNECTED)?;
    if bytes == b"busy" {
        return Err("An event trial is already running.");
    }
    let line = std::str::from_utf8(&bytes).map_err(|_| DISCONNECTED)?;
    let (kind, code) = line.split_once(' ').ok_or(DISCONNECTED)?;
    if code.len() != length || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DISCONNECTED);
    }
    Ok((kind.to_owned(), code.to_owned()))
}

pub(super) async fn interact(client: UnixStream) -> Result<(), &'static str> {
    let mut peer = BufReader::new(client);
    let (kind, trial) = code_line(&mut peer, 32).await?;
    if kind != "trial" {
        return Err(DISCONNECTED);
    }
    print_private(format!("Trial code {trial}")).await?;
    let (kind, challenge) = code_line(&mut peer, 6).await?;
    if kind != "confirm" {
        return Err(DISCONNECTED);
    }
    let confirmation = operator_confirmation(challenge.clone())?;
    tokio::select! {
        biased;
        _ = peer.fill_buf() => return Err(DISCONNECTED),
        result = confirmation => if !matches!(result, Ok(true)) { return Err(REFUSED); }
    }
    peer.get_mut()
        .write_all(format!("{challenge}\n").as_bytes())
        .await
        .map_err(|_| DISCONNECTED)?;
    let (kind, receipt) = code_line(&mut peer, 16).await?;
    match kind.as_str() {
        "accepted" => {
            print_private(format!("Callback accepted the event. Receipt {receipt}")).await
        }
        "unknown" => {
            print_private(format!("Callback acceptance is unknown. Receipt {receipt}")).await?;
            Err(DISCONNECTED)
        }
        _ => Err(DISCONNECTED),
    }
}
