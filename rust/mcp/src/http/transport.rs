// SPDX-License-Identifier: AGPL-3.0-only

use std::{convert::Infallible, sync::Arc, time::Duration};

use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response,
    body::{Body, Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::AbortHandle,
    time::{Instant, sleep_until, timeout},
};

use super::{
    Serving, Site,
    diagnostics::{BrowserStep, TokenAttempt},
    dispatch::Failure,
};
use crate::{
    RequestBody,
    request_budget::{self, RequestBudget},
};

pub(super) type Reply = Response<Full<Bytes>>;

struct AbortQueuedWorker(AbortHandle);

impl Drop for AbortQueuedWorker {
    fn drop(&mut self) {
        // Tokio can cancel a queued blocking closure but leaves a running one alone.
        self.0.abort();
    }
}

pub(super) async fn listen<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    accept: impl AsyncFn() -> std::io::Result<S>,
    state: Arc<Serving>,
    site: Site,
    limit: usize,
) -> std::io::Result<()> {
    // Separate budgets reserve workers for withdrawal even if all reads stall.
    let slots = Arc::new(Semaphore::new(limit));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return Ok(());
        };
        let socket = accept().await?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let (budget, connection_open) = RequestBudget::new(deadline);
        let state = state.clone();
        let slot = Arc::new(slot);
        tokio::spawn(async move {
            let _connection_open = connection_open;
            let handler = service_fn(move |request| {
                respond(state.clone(), site, request, slot.clone(), budget.clone())
            });
            let mut http = http1::Builder::new();
            http.keep_alive(false)
                .max_header_size(32 * 1024)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5));
            let connection = http.serve_connection(TokioIo::new(socket), handler);
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => (),
                _ = connection => (),
            }
        });
    }
}

async fn respond(
    state: Arc<Serving>,
    site: Site,
    request: Request<Incoming>,
    slot: Arc<OwnedSemaphorePermit>,
    budget: RequestBudget,
) -> Result<Reply, Infallible> {
    // The response channel closes on cancellation. Enqueue within the final
    // grant check, but release the store locks before handing bytes to Hyper.
    let (send, mut receive) = mpsc::channel(1);
    let worker = state.clone();
    // A queued closure must not retain admission after its connection closes.
    let worker_slot = Arc::downgrade(&slot);
    let worker_budget = budget.clone();
    // Keep early refusals observable without inspecting credentials or the body.
    let is_token = matches!(site, Site::Issuer)
        && request.method() == hyper::Method::POST
        && request.uri().authority().is_none()
        && request.uri().path() == "/token";
    let work = tokio::task::spawn_blocking(move || {
        let mut token = TokenAttempt::default();
        let Some(_slot) = worker_slot.upgrade() else {
            return (Err(Failure::Unavailable), token);
        };
        let result = worker_budget.run(|| {
            if !request_budget::is_active() {
                return Err(Failure::Unavailable);
            }
            worker.endpoint.dispatch(site, request, &send, &mut token)
        });
        (result, token)
    });
    let _abort_queued = AbortQueuedWorker(work.abort_handle());
    let (result, token) = work
        .await
        .unwrap_or((Err(Failure::Unavailable), TokenAttempt::default()));
    let result = match result {
        Ok(()) if budget.active() => receive.try_recv().map_err(|_| Failure::Unavailable),
        Err(problem) => Err(problem),
        Ok(()) => Err(Failure::Unavailable),
    };
    if is_token {
        state.observer.token(token, result.as_ref().err());
    }
    if matches!(&result, Err(Failure::Expired)) {
        state.observer.expired();
    }
    let mut reply = result.unwrap_or_else(|problem| state.endpoint.failure(problem));
    if let Some(step) = reply.extensions_mut().remove::<BrowserStep>() {
        state.observer.browser(step, reply.status().as_u16());
    }
    reply.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    if matches!(site, Site::Issuer) {
        reply
            .headers_mut()
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(header::HeaderValue::from_static(
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            ));
        reply.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        );
        reply
            .headers_mut()
            .entry(header::REFERRER_POLICY)
            .or_insert(header::HeaderValue::from_static("no-referrer"));
        reply
            .headers_mut()
            .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
    }
    Ok(reply)
}

// Called only from a bounded blocking worker. Authentication precedes polling
// the incoming stream. Neither a grant lock nor a database transaction is held.
pub(super) fn collect(input: Incoming) -> Result<RequestBody, Failure> {
    if input.size_hint().lower() > crate::MAX_BODY_BYTES as u64 {
        return Err(Failure::TooLarge);
    }
    tokio::runtime::Handle::current().block_on(async {
        request_budget::cancel_read(timeout(Duration::from_secs(5), read(input)))
            .await
            .ok_or(Failure::Unavailable)?
            .unwrap_or(Err(Failure::Invalid))
    })
}

async fn read(mut input: Incoming) -> Result<RequestBody, Failure> {
    let mut body = RequestBody::default();
    while let Some(frame) = input.frame().await {
        let data = frame
            .map_err(|_| Failure::Invalid)?
            .into_data()
            .map_err(|_| Failure::Invalid)?;
        body = body.append(&data).map_err(|_| Failure::TooLarge)?;
    }
    Ok(body)
}
