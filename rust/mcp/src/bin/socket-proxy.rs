// SPDX-License-Identifier: AGPL-3.0-only

use std::{env, io, net::Ipv4Addr, process::ExitCode};

use ponsonby_mcp::socket_proxy::{serve, target_path};
use tokio::{
    net::TcpListener,
    runtime::Builder,
    signal::unix::{SignalKind, signal},
};

fn main() -> ExitCode {
    if run().is_err() {
        eprintln!("The private HTTP proxy could not start.");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> io::Result<()> {
    let target = target_path(env::args_os().skip(1)).ok_or(io::ErrorKind::InvalidInput)?;

    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            // Install the handler before the listener becomes reachable.
            let mut terminate = signal(SignalKind::terminate())?;
            let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 8080)).await?;
            serve(listener, &target, async {
                terminate.recv().await;
            })
            .await
        })
}
