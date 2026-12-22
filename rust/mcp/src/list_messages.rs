// SPDX-License-Identifier: AGPL-3.0-only

//! Authenticated list_messages for one approved mailbox folder.

use std::fmt;

use serde_json::Value;

use crate::{
    RequestBody,
    inbox_listing::{ListingGrant, ListingSource, prepare_page},
    mail_page::{PageCall, PageOptions},
    protocol::Revision,
};

/// Serialize the final permission check and synchronous enqueue with revocation.
/// Supply None on uncertainty or loss of the original authenticated session.
pub trait ListAccess: ListingSource {
    fn release_page(&self, enqueue: impl FnOnce(Option<ListingGrant<'_>>));
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRequest;

impl fmt::Display for InvalidRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid list_messages request.")
    }
}

impl std::error::Error for InvalidRequest {}

pub fn handle_list_messages(
    body: RequestBody,
    protocol: Option<&str>,
    access: &impl ListAccess,
    key: &[u8; 32],
    send: impl FnOnce(Vec<u8>),
) -> Result<(), InvalidRequest> {
    Revision::subsequent(protocol).map_err(|_| InvalidRequest)?;
    let request: Value = serde_json::from_slice(&body.into_bytes()).map_err(|_| InvalidRequest)?;
    let call = PageCall::parse(&request, "list_messages").ok_or(InvalidRequest)?;
    let Some(args) = PageOptions::parse(call.params, &[]) else {
        send(call.invalid_arguments());
        return Ok(());
    };
    let unavailable = call.unavailable();
    let Ok((grant, page)) = prepare_page(access, key, args.folder, args.limit, args.cursor) else {
        send(unavailable);
        return Ok(());
    };
    let Some(response) = call.success(&page) else {
        send(unavailable);
        return Ok(());
    };
    access.release_page(|current| {
        send(if current.is_some_and(|latest| grant.current(&latest)) {
            response
        } else {
            unavailable
        });
    });
    Ok(())
}
