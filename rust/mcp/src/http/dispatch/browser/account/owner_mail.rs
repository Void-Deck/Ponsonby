// SPDX-License-Identifier: AGPL-3.0-only

//! Translate the mailbox owner's separate folder and permission controls.
//! Folder identities always come from the signed-in account's prepared review.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write};

use super::{
    super::page::{checkbox, text},
    folders,
};
use crate::{
    account_folders::{
        AccountDraftChoice, AccountFolderChoice, AccountMailOffer, AccountMailPermissions,
        DraftCreation, SEPARATE_DRAFTS,
    },
    session_ledger::accounts::MailSuggestions,
};

type Fields<'a> = BTreeMap<Cow<'a, str>, Cow<'a, str>>;

const RECHECK: &str = "Check folders and calendars again, then review your choices.";
const SEND_REQUEST_FIELD: &str = "draft-request-send";
const SEND_REQUEST_NEEDS_ACCESS: &str = "To allow send requests, choose a folder that supports both draft permissions and select Save drafts and Reopen drafts.";

pub(super) enum DraftCreationChoice {
    DraftAccess(DraftCreation),
    WithSendRequests,
}

impl DraftCreationChoice {
    pub(super) fn access(&self) -> DraftCreation {
        match self {
            Self::DraftAccess(access) => *access,
            Self::WithSendRequests => DraftCreation::OpenAndSave,
        }
    }
}

fn checked(fields: &mut Fields<'_>, name: &str) -> Result<bool, &'static str> {
    match fields.remove(name).as_deref() {
        Some("on") => Ok(true),
        None => Ok(false),
        _ => Err(RECHECK),
    }
}

pub(super) fn select(
    offer: &AccountMailOffer,
    fields: &mut Fields<'_>,
    approving: bool,
) -> Result<(AccountMailPermissions, Option<DraftCreationChoice>), &'static str> {
    if !folders::bounded(offer) {
        return Err(RECHECK);
    }
    let mut result = AccountMailPermissions::default();
    for (index, folder) in offer.folders.iter().enumerate() {
        let list = checked(fields, &format!("folder-{index}-list"))?;
        let read = checked(fields, &format!("folder-{index}-read"))?;
        let search = fields.remove(format!("folder-{index}-search").as_str());
        // Rechecking discards edits. Consume the offered controls but only
        // require complete permission combinations on Allow access.
        let mode = match (list, read, search.as_deref().unwrap_or("off")) {
            (_, _, "off" | "search" | "full") if !approving => continue,
            (false, false, "off") => continue,
            (false, _, _) => {
                return Err("Select List messages in each folder you want to read or search.");
            }
            (true, false, "off") => "list",
            (true, true, "off") => "read",
            (true, false, "search") => "search",
            (true, true, "search") => "read-search",
            (true, true, "full") => "full",
            (true, false, "full") => {
                return Err("To search message text, select Read message text in that folder.");
            }
            _ => return Err(RECHECK),
        };
        result.folders.push(AccountFolderChoice {
            rights: folder.rights.selected(mode).ok_or(RECHECK)?,
            ..folder.clone()
        });
    }
    let creation = select_draft(offer, fields, &mut result, approving)?;
    if !result.is_valid() {
        return Err(
            "Choose a separate folder for drafts or clear its mail permissions. The two folders must have distinct mailbox identities.",
        );
    }
    Ok((result, creation))
}

fn select_draft(
    offer: &AccountMailOffer,
    fields: &mut Fields<'_>,
    result: &mut AccountMailPermissions,
    approving: bool,
) -> Result<Option<DraftCreationChoice>, &'static str> {
    let write = checked(fields, "draft-save")?;
    let read = checked(fields, "draft-open")?;
    let request_send = checked(fields, SEND_REQUEST_FIELD)?;
    let destination = fields.remove("draft-destination");
    if request_send && !offer.offers_send_requests() {
        return Err(RECHECK);
    }
    if approving && request_send && !(read && write && destination.is_some()) {
        return Err(SEND_REQUEST_NEEDS_ACCESS);
    }
    match destination.as_deref() {
        None if !approving || (!write && !read) => Ok(None),
        None => Err("Choose a folder for drafts or clear both draft permissions."),
        Some("create") => {
            let offered = offer.creation.ok_or(RECHECK)?;
            if !approving {
                return Ok(None);
            }
            if !write {
                return if read {
                    Err(
                        "To create Ponsonby Drafts, select Save drafts. To reopen drafts only, choose an existing folder.",
                    )
                } else {
                    Ok(None)
                };
            }
            let requested = if request_send {
                DraftCreationChoice::WithSendRequests
            } else if read {
                DraftCreationChoice::DraftAccess(DraftCreation::OpenAndSave)
            } else {
                DraftCreationChoice::DraftAccess(DraftCreation::Save)
            };
            offered
                .permits(requested.access())
                .then_some(Some(requested))
                .ok_or(RECHECK)
        }
        Some(value) => {
            let index = value.parse::<usize>().map_err(|_| RECHECK)?;
            if index.to_string() != value {
                return Err(RECHECK);
            }
            let target = offer.drafts.get(index).ok_or(RECHECK)?;
            if !approving {
                return Ok(None);
            }
            if write && !target.write {
                return Err("Choose a writable drafts folder or clear Save drafts.");
            }
            if read && !target.read {
                return Err("Choose a readable drafts folder or clear Reopen drafts.");
            }
            if read || write {
                result.draft = Some(AccountDraftChoice {
                    folder: target.folder.clone(),
                    read,
                    write,
                });
            }
            if request_send {
                result
                    .allow_send_requests()
                    .ok_or(SEND_REQUEST_NEEDS_ACCESS)?;
            }
            Ok(None)
        }
    }
}

pub(super) fn render(offer: &AccountMailOffer, saved: Option<&MailSuggestions>) -> String {
    let saved = saved.filter(|saved| saved.policy == offer.policy);
    let mut html = String::new();
    if !offer.folders.is_empty() {
        html.push_str(
            r#"<fieldset class="mail-choice folders"><legend>Other mail folders</legend>
<p>Choose a folder to set its permissions. Leave the folder you use for drafts off here.</p>"#,
        );
        for (index, folder) in offer.folders.iter().enumerate() {
            html.push_str(&folder_controls(index, folder, saved));
        }
        html.push_str(r#"<details class="learn"><summary aria-label="Learn more about folder access">Learn more</summary>
<p>Listing shows the sender, subject, time received, read status and a message reference. Reading gives the app the plain text of messages.</p>
<p>Search covers current and future messages. Searching message text also requires permission to read it.</p></details></fieldset>"#);
    }
    html.push_str(&draft_controls(offer, saved));
    html
}

fn folder_controls(
    index: usize,
    folder: &AccountFolderChoice,
    saved: Option<&MailSuggestions>,
) -> String {
    let current = ["list", "read", "search", "read-search", "full"]
        .into_iter()
        .find(|mode| {
            folder.rights.selected(mode).is_some_and(|rights| {
                saved.is_some_and(|s| {
                    s.selects_folder(&AccountFolderChoice {
                        rights,
                        ..folder.clone()
                    })
                })
            })
        });
    let name = format!("folder-{index}");
    let open = if current.is_some() { " open" } else { "" };
    let path = text(&folder.folder.path);
    let list = checkbox(
        &format!("{name}-list"),
        "List messages",
        true,
        current.is_some(),
        None,
    );
    let read = checkbox(
        &format!("{name}-read"),
        "Read message text",
        folder.rights.body,
        matches!(current, Some("read" | "read-search" | "full")),
        None,
    );
    let mut search = String::new();
    for (mode, label, selected) in [
        ("off", "No search", false),
        (
            "search",
            "Sender, subject and date",
            matches!(current, Some("search" | "read-search")),
        ),
        ("full", "Also search message text", current == Some("full")),
    ] {
        if mode == "off" || folder.rights.selected(mode).is_some() {
            let selected = if selected { " selected" } else { "" };
            let _ = write!(
                search,
                r#"<option value="{mode}"{selected}>{label}</option>"#
            );
        }
    }
    format!(
        r#"<details class="folder"{open}><summary id="{name}"><bdi>{path}</bdi><span class="active">Permissions selected</span></summary>
<div role="group" aria-labelledby="{name}">{list}{read}
<label for="{name}-search">Search</label><select id="{name}-search" name="{name}-search">{search}</select>
<p class="listing-needed" role="status">Select List messages to read or search this folder.</p>
<p class="text-needed" role="status">Select Read message text to search it.</p></div></details>"#
    )
}

// A saved grant is a digest of an exact destination and permission set.
// Only restore it when that same combination is still available.
fn saved_draft(offer: &AccountMailOffer, saved: &MailSuggestions) -> Option<(usize, bool, bool)> {
    for (index, target) in offer.drafts.iter().enumerate() {
        for (read, write) in [(true, true), (true, false), (false, true)] {
            if (!read || target.read)
                && (!write || target.write)
                && saved.selects_draft(&AccountDraftChoice {
                    folder: target.folder.clone(),
                    read,
                    write,
                })
            {
                return Some((index, read, write));
            }
        }
    }
    None
}

fn draft_controls(offer: &AccountMailOffer, saved: Option<&MailSuggestions>) -> String {
    let mut html = String::from(r#"<fieldset class="mail-choice drafts"><legend>Drafts</legend>"#);
    if offer.creation.is_none() && offer.drafts.is_empty() {
        html.push_str(folders::UNAVAILABLE);
        html.push_str("</fieldset>");
        return html;
    }
    let current = saved.and_then(|s| saved_draft(offer, s));
    html.push_str(r#"<p>Choose one folder, then set permissions. The app can only use drafts managed by Ponsonby. Saving a draft never sends mail.</p>
<h2>Draft folder</h2>"#);
    if offer.creation.is_some() {
        let send_requests = if offer.creation == Some(DraftCreation::OpenAndSave) {
            "yes"
        } else {
            "no"
        };
        let _ = write!(
            html,
            r#"<label class="destination"><input type="radio" name="draft-destination" value="create" data-send-requests="{send_requests}" aria-describedby="create-info"><span>Create {SEPARATE_DRAFTS} <small>Recommended</small></span></label>
<p id="create-info">Select Save drafts and Allow access to create this private folder. It stays in your mailbox if you disconnect.</p>"#
        );
    }
    let mut targets: Vec<_> = offer.drafts.iter().enumerate().collect();
    targets.sort_by_key(|(_, d)| d.folder.path != SEPARATE_DRAFTS);
    if !targets.is_empty() {
        html.push_str("<h3>Existing folders</h3>");
    }
    for (index, target) in targets {
        let checked = if current.is_some_and(|(i, _, _)| i == index) {
            " checked"
        } else {
            ""
        };
        let path = text(&target.folder.path);
        let note = if !target.write {
            "Reopen only"
        } else if !target.read {
            "Save only"
        } else if target.folder.path == SEPARATE_DRAFTS {
            "Recommended"
        } else {
            ""
        };
        let writable = if target.write { "yes" } else { "no" };
        let send_requests = if target.can_open_and_save() {
            "yes"
        } else {
            "no"
        };
        let _ = write!(
            html,
            r#"<label class="destination"><input type="radio" name="draft-destination" data-writable="{writable}" data-send-requests="{send_requests}" value="{index}"{checked}><span><bdi>{path}</bdi> <small>{note}</small></span></label>"#
        );
    }
    html.push_str(r#"<div class="draft-rights"><h2>Draft permissions</h2>"#);
    html.push_str(&checkbox(
        "draft-save",
        "Save drafts",
        offer.creation.is_some() || offer.drafts.iter().any(|d| d.write),
        current.is_some_and(|(_, _, write)| write),
        None,
    ));
    html.push_str(&checkbox(
        "draft-open",
        "Reopen drafts",
        offer.creation == Some(DraftCreation::OpenAndSave) || offer.drafts.iter().any(|d| d.read),
        current.is_some_and(|(_, read, _)| read),
        None,
    ));
    if offer.offers_send_requests() {
        let control = checkbox(
            SEND_REQUEST_FIELD,
            "Allow send requests",
            true,
            false,
            Some("send-request-info"),
        );
        let _ = write!(
            html,
            r#"<div class="send-request-choice">{control}
<p id="send-request-info">This lets the app ask you to review an exact draft. You’ll need to set up a passkey separately and approve each message individually. Sending is unavailable for now.</p>
<p class="send-request-needs-access" role="status">{SEND_REQUEST_NEEDS_ACCESS} Or clear Allow send requests.</p></div>"#,
        );
    }
    html.push_str(
        r#"<p class="save-needed" role="status">Select Save drafts to create the folder.</p>
<p class="read-only" role="status">This folder only allows reopening drafts. Clear Save drafts or choose another folder.</p>
<p>Leave permissions off for no draft access.</p></div></fieldset>"#,
    );
    html
}
