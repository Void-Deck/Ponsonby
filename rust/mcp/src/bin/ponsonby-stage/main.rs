// SPDX-License-Identifier: AGPL-3.0-only

//! Run one role of the private Rust application.

mod approved_sending;
mod event_trial;
mod mail_link;
mod owner;
#[cfg(feature = "approval-rehearsal")]
mod rehearsal;
mod settings;
mod submission;

use std::{
    env,
    ffi::OsString,
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime},
};

use ponsonby_mcp::http::{
    CalendarStorageError, InstalledReader, Listeners, diagnostics::watch_oauth,
};
use tokio::{
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    sync::oneshot,
    task::JoinSet,
    time::timeout,
};

use approved_sending::ApprovedSending;

const DRAIN_LIMIT: Duration = Duration::from_secs(30);

enum Enrollment {
    Profile {
        settings: PathBuf,
        link: Option<PathBuf>,
    },
    Installed {
        root: PathBuf,
        ca: PathBuf,
        link: PathBuf,
        approved_sending: Option<ApprovedSending>,
    },
}

struct Launch {
    enrollment: Enrollment,
    mcp: PathBuf,
    sign_in: PathBuf,
}

impl Launch {
    fn read(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let settings = PathBuf::from(args.next()?);
        let mcp = PathBuf::from(args.next()?);
        let sign_in = PathBuf::from(args.next()?);
        if [&settings, &mcp, &sign_in]
            .into_iter()
            .any(|path| !path.is_absolute())
        {
            return None;
        }
        let mail_link = match args.next() {
            None => None,
            Some(flag) if flag == "--mail-link" => {
                let path = PathBuf::from(args.next()?);
                if !path.is_absolute() || args.next().is_some() {
                    return None;
                }
                Some(path)
            }
            Some(_) => return None,
        };
        Some(Self {
            enrollment: Enrollment::Profile {
                settings,
                link: mail_link,
            },
            mcp,
            sign_in,
        })
    }

    fn installed(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let [root, ca, mcp, sign_in, link]: [PathBuf; 5] = args
            .by_ref()
            .take(5)
            .map(PathBuf::from)
            .collect::<Vec<_>>()
            .try_into()
            .ok()?;
        if [&root, &ca, &mcp, &sign_in, &link]
            .iter()
            .any(|p| !p.is_absolute())
        {
            return None;
        }
        let approved_sending = match args.next() {
            None => None,
            Some(flag) if flag == "--approved-sending" => Some(ApprovedSending::read(args)?),
            Some(_) => return None,
        };
        Some(Self {
            enrollment: Enrollment::Installed {
                root,
                ca,
                link,
                approved_sending,
            },
            mcp,
            sign_in,
        })
    }

    async fn open(
        self,
        uid: u32,
    ) -> Result<(Listeners, Option<mail_link::MailLink>), &'static str> {
        const LINK: &str = "The Mailcow link could not start.";
        const START: &str = "The private HTTP listeners could not start.";
        let (mcp, issuer) = (&self.mcp, &self.sign_in);
        match self.enrollment {
            Enrollment::Profile { settings, link } => {
                let input =
                    settings::read(&settings, uid).ok_or("Private settings were refused.")?;
                let forward = match link {
                    Some(path) => Some(
                        mail_link::MailLink::open(&path, &input, mcp, issuer)
                            .await
                            .ok_or(LINK)?,
                    ),
                    None => None,
                };
                let listeners = Listeners::open_private(&input, now, mcp, issuer)
                    .await
                    .ok_or(START)?;
                Ok((listeners, forward))
            }
            Enrollment::Installed {
                root,
                ca,
                link,
                approved_sending,
            } => {
                let pem = settings::trust(&ca, uid).ok_or(START)?;
                let reader = InstalledReader::prepare(&root, uid, &pem, now).ok_or(START)?;
                let forward = mail_link::MailLink::installed(&root, &link, mcp, issuer)
                    .await
                    .ok_or(LINK)?;
                let reader = match approved_sending {
                    Some(sending) => sending.activate(reader, &link, uid)?,
                    #[cfg(feature = "approval-rehearsal")]
                    None => rehearsal::prepare(reader)?,
                    #[cfg(not(feature = "approval-rehearsal"))]
                    None => reader,
                };
                let listeners = reader.bind(mcp, issuer).await.ok_or(START)?;
                Ok((listeners, Some(forward)))
            }
        }
    }
}

fn now() -> Option<i64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs()
        .try_into()
        .ok()
}

fn shutdown() -> Result<impl Future<Output = ()>, &'static str> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| "Signal setup failed.")?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| "Signal setup failed.")?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
    })
}

async fn serve(launch: Launch) -> Result<(), &'static str> {
    let stopping = shutdown()?;
    tokio::pin!(stopping);

    let uid = settings::current_uid().ok_or("Reader identity is unavailable.")?;
    let (listeners, mail_link) = tokio::select! {
        biased;
        _ = &mut stopping => return Ok(()),
        result = launch.open(uid) => result?,
    };

    let mut forwards = JoinSet::new();
    if let Some(mail_link) = mail_link {
        mail_link.start(&mut forwards);
    }
    let (close, closed) = oneshot::channel();
    let http = listeners.serve_until(async {
        let _ = closed.await;
        Ok(())
    });
    tokio::pin!(http);

    let stop_reason = tokio::select! {
        biased;
        _ = &mut stopping => Ok(()),
        result = &mut http => return result.map_err(|_| "A private HTTP listener failed."),
        Some(_) = forwards.join_next() => Err("A Mailcow forward stopped."),
    };
    let _ = close.send(());

    // Accepted requests retain their existing deadlines and can use the
    // forwards until the listener and its blocking workers finish draining.
    let outcome = timeout(DRAIN_LIMIT, &mut http).await;
    forwards.shutdown().await;
    outcome
        .map_err(|_| "The private service did not drain in time.")?
        .map_err(|error| {
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<CalendarStorageError>())
            {
                CalendarStorageError::MESSAGE
            } else {
                "The reader could not finish shutting down safely."
            }
        })?;
    stop_reason
}

enum Service {
    Upgrade(Vec<OsString>),
    VerifyServerInstall(Vec<OsString>),
    Submission(submission::Command),
    Reader(Launch),
    Provider(mail_link::RelayLaunch),
    EventTrial(PathBuf),
    EventDelivery { shared: PathBuf, control: PathBuf },
    TestDelivery(PathBuf),
    EventHealth(PathBuf),
    WatchOAuth { root: PathBuf, duration: Duration },
}

fn watch_arguments(mut args: impl Iterator<Item = OsString>) -> Option<Service> {
    let root = PathBuf::from(args.next()?);
    let duration = args.next()?;
    let seconds = duration.to_str()?;
    if !seconds.bytes().all(|byte| byte.is_ascii_digit()) || args.next().is_some() {
        return None;
    }
    Some(Service::WatchOAuth {
        root,
        duration: Duration::from_secs(seconds.parse().ok()?),
    })
}

async fn run_service(service: Service) -> Result<(), &'static str> {
    match service {
        Service::Upgrade(args) => owner::verify_upgrade(args).await,
        Service::VerifyServerInstall(args) => owner::verify_server_install(args).await,
        Service::Submission(command) => submission::run(command).await,
        Service::Reader(launch) => serve(launch).await,
        Service::WatchOAuth { root, duration } => {
            let uid = settings::current_uid().ok_or("Reader identity is unavailable.")?;
            watch_oauth(&root, uid, duration, shutdown()?).await
        }
        Service::EventDelivery { shared, control } => {
            let uid = settings::current_uid().ok_or("Delivery identity is unavailable.")?;
            event_trial::serve(shared, control, uid, shutdown()?).await
        }
        Service::EventHealth(dir) => {
            let uid = settings::current_uid().ok_or("Delivery identity is unavailable.")?;
            event_trial::check_health(&dir, uid).await
        }
        Service::TestDelivery(dir) => {
            let uid = settings::current_uid().ok_or("Trial identity is unavailable.")?;
            tokio::select! {
                biased;
                _ = shutdown()? => Err("The event trial was interrupted."),
                result = timeout(Duration::from_secs(1200), event_trial::start_trial(&dir, uid)) =>
                    result.map_err(|_| "The event trial timed out.")?,
            }
        }
        Service::EventTrial(dir) => {
            let uid = settings::current_uid().ok_or("Trial identity is unavailable.")?;
            tokio::select! {
                biased;
                _ = shutdown()? => Ok(()),
                result = timeout(Duration::from_secs(1200), event_trial::run(dir, uid)) =>
                    result.map_err(|_| "The event trial timed out.")?,
            }
        }
        Service::Provider(launch) => {
            let uid = settings::current_uid().ok_or("Mailcow link identity is unavailable.")?;
            launch.serve(uid, shutdown()?).await
        }
    }
}

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    // Tokio can panic while allocating its signal sockets. Install a private
    // diagnostic before any command builds a runtime or starts a worker.
    let refusal = match command.as_deref().and_then(|mode| mode.to_str()) {
        Some("owner-installed") => owner::INSTALLED_REFUSED,
        Some("revoke-installed") => owner::REVOCATION_REFUSED,
        Some("verify-upgrade") => owner::UPGRADE_REFUSED,
        Some("verify-server-install") => owner::SERVER_INSTALL_REFUSED,
        Some("verify-installed") => owner::ENROLLMENT_REFUSED,
        Some("watch-oauth") => "The private OAuth watch could not start.",
        _ => "The private command failed.",
    };
    std::panic::set_hook(Box::new(move |_| eprintln!("{refusal}")));
    let launch = match command {
        Some(mode) if mode == "initialize-approved-sending" => {
            return approved_sending::initialize(args);
        }
        #[cfg(feature = "approval-rehearsal")]
        Some(mode) if mode == "initialize-approval-rehearsal" => {
            return rehearsal::initialize(args);
        }
        Some(mode) if mode == "verify-installed" => return owner::verify_installed(args),
        Some(mode) if mode == "revoke-installed" => return owner::revoke_installed(args),
        Some(mode) if mode == "verify-upgrade" => Some(Service::Upgrade(args.collect())),
        Some(mode) if mode == "verify-submission" && args.next().is_none() => {
            Some(Service::Submission(submission::Command::Verify))
        }
        Some(mode) if mode == "diagnose-submission" && args.next().is_none() => {
            Some(Service::Submission(submission::Command::Diagnose))
        }
        Some(mode) if mode == "verify-server-install" => {
            Some(Service::VerifyServerInstall(args.collect()))
        }
        Some(mode) if mode == "serve-installed" => Launch::installed(args).map(Service::Reader),
        Some(mode) if mode == "owner-installed" => return owner::installed(args),
        Some(mode) if mode == "owner" => return owner::run(args),
        Some(mode) if mode == "serve" => Launch::read(args).map(Service::Reader),
        Some(mode) if mode == "event-delivery" => {
            match args.map(PathBuf::from).collect::<Vec<_>>().as_slice() {
                [shared, control]
                    if shared.is_absolute() && control.is_absolute() && shared != control =>
                {
                    Some(Service::EventDelivery {
                        shared: shared.clone(),
                        control: control.clone(),
                    })
                }
                _ => None,
            }
        }
        Some(mode) if mode == "event-health" => args
            .next()
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && args.next().is_none())
            .map(Service::EventHealth),
        Some(mode) if mode == "event-trial" => {
            match args.map(PathBuf::from).collect::<Vec<_>>().as_slice() {
                [dir] if dir.is_absolute() => Some(Service::EventTrial(dir.clone())),
                [flag, dir] if flag == std::path::Path::new("--service") && dir.is_absolute() => {
                    Some(Service::TestDelivery(dir.clone()))
                }
                _ => None,
            }
        }
        Some(mode) if mode == "watch-oauth" => watch_arguments(args),
        Some(mode) if mode == "mail-link" => {
            mail_link::RelayLaunch::read(args).map(Service::Provider)
        }
        _ => None,
    }
    .ok_or("Invalid private service arguments.")?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(24)
        .build()
        .map_err(|_| match &launch {
            Service::Upgrade(_) => owner::UPGRADE_REFUSED,
            Service::VerifyServerInstall(_) | Service::Submission(_) => {
                owner::SERVER_INSTALL_REFUSED
            }
            Service::WatchOAuth { .. } => "The private OAuth watch could not start.",
            Service::Reader(_)
            | Service::Provider(_)
            | Service::EventTrial(_)
            | Service::TestDelivery(_)
            | Service::EventDelivery { .. }
            | Service::EventHealth(_) => "The private service runtime could not start.",
        })?;
    let result = runtime.block_on(run_service(launch));
    // A stuck blocking worker cannot make the process exceed the drain limit.
    runtime.shutdown_background();
    result
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
