// SPDX-License-Identifier: AGPL-3.0-only

use super::{LOOPBACK, SUBMISSION, WATCHDOG, assert_no_connection, idle_listener, link};
use std::fs;
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub(super) struct Relay {
    imaps: TcpListener,
    https: TcpListener,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Relay {
    pub(super) async fn start(
        case: &'static str,
        directory: &Path,
        uid: u32,
        submission: Option<(u16, u32)>,
    ) -> Self {
        let imaps = idle_listener();
        let https = idle_listener();
        let mut link = link(&imaps, &https);
        if let Some((port, reader)) = submission {
            link = link
                .with_submission(LOOPBACK, &port.to_string(), reader)
                .unwrap();
        }

        let (stop, shutdown) = oneshot::channel();
        let directory = directory.to_owned();
        let service_directory = directory.clone();
        let mut task = tokio::spawn(async move {
            link.serve(&service_directory, uid, async {
                let _ = shutdown.await;
            })
            .await
        });
        let mut sockets = vec!["imaps.sock", "https.sock"];
        if submission.is_some() {
            sockets.push(SUBMISSION);
        }
        timeout(WATCHDOG, async {
            while !sockets.iter().all(|socket| {
                fs::symlink_metadata(directory.join(socket))
                    .is_ok_and(|metadata| metadata.file_type().is_socket())
            }) {
                if task.is_finished() {
                    match (&mut task).await {
                        Ok(Ok(())) => panic!("{case}: Mailcow link exited before binding"),
                        Ok(Err(error)) => {
                            panic!(
                                "{case}: Mailcow link failed before binding ({:?})",
                                error.kind()
                            )
                        }
                        Err(error) if error.is_cancelled() => {
                            panic!("{case}: Mailcow link task was cancelled before binding")
                        }
                        Err(_) => panic!("{case}: Mailcow link task panicked before binding"),
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{case}: Mailcow link did not bind before the watchdog"));

        Self {
            imaps,
            https,
            stop,
            task,
        }
    }

    pub(super) async fn finish(self) {
        self.stop.send(()).expect("Mailcow link still serving");
        timeout(WATCHDOG, self.task)
            .await
            .expect("Mailcow link shutdown completed")
            .expect("Mailcow link task joined")
            .expect("Mailcow link shut down successfully");
        assert_no_connection(&self.imaps);
        assert_no_connection(&self.https);
    }
}
