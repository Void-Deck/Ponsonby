// SPDX-License-Identifier: AGPL-3.0-only

//! Review metadata for the signed-in account using its verified IMAP login.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write, time::Instant};

use super::super::page::{rights, search_fields, text};
use crate::{
    account_folders::{
        AccountDraftChoice, AccountFolder, AccountFolderChoice, AccountMailOffer,
        AccountMailPermissions,
    },
    imap::ImapAccount,
    inbox_grants::SearchField,
    outbox::Access,
    session_ledger::accounts::MailSuggestions,
    stored_session::DraftSource,
};

const MAX_OFFER_BYTES: usize = 6144;

pub(super) fn discover(
    source: Option<&DraftSource<'_>>,
    imap: &ImapAccount<'_>,
    history: &[String],
    deadline: Instant,
    current: impl Fn() -> bool,
) -> Option<AccountMailOffer> {
    let settings = &source?.settings;
    let (policy, version) = settings.account_policy()?;
    let exclusions = settings.account_exclusions(imap.username, &policy, history)?;
    let mut offer = AccountMailOffer {
        policy: version,
        folders: Vec::new(),
        drafts: Vec::new(),
    };

    let mut drafts = Vec::new();
    for path in &policy.drafts.folders {
        let mut write = policy.drafts.write;
        let verified = if write {
            imap.inspect_draft_folder(path, Access::Write, deadline, &current)
                .ok()
        } else {
            None
        };
        let found = verified.or_else(|| {
            write = false;
            if !policy.drafts.read {
                return None;
            }
            imap.inspect_draft_folder(path, Access::Read, deadline, &current)
                .ok()
        });
        let Some((uid_validity, provider_id, _)) = found else {
            continue;
        };
        drafts.push(AccountDraftChoice {
            folder: AccountFolder {
                path: path.clone(),
                uid_validity,
                provider_id,
            },
            read: policy.drafts.read,
            write,
        });
    }
    for (index, candidate) in drafts.iter().enumerate() {
        if drafts
            .iter()
            .enumerate()
            .any(|(other, option)| other != index && option.folder.aliases(&candidate.folder))
        {
            continue;
        }
        offer.drafts.push(candidate.clone());
        if !bounded(&offer) {
            offer.drafts.pop();
        }
    }

    {
        let mut folders = Vec::new();
        for rule in &policy.folders {
            let Ok((uid_validity, provider_id)) =
                imap.inspect_private_folder(&rule.path, deadline, &current)
            else {
                continue;
            };
            let folder = AccountFolder {
                path: rule.path.clone(),
                uid_validity,
                provider_id,
            };
            if exclusions.contains(folder.target(&rule.key), folder.provider_id.as_deref())
                || drafts.iter().any(|option| option.folder.overlaps(&folder))
            {
                continue;
            }
            folders.push(AccountFolderChoice {
                key: rule.key.clone(),
                folder,
                rights: rule.rights()?,
            });
        }
        for (index, candidate) in folders.iter().enumerate() {
            if folders
                .iter()
                .enumerate()
                .any(|(other, option)| other != index && option.folder.aliases(&candidate.folder))
            {
                continue;
            }
            offer.folders.push(candidate.clone());
            if !bounded(&offer) {
                offer.folders.pop();
            }
        }
    }

    (current()
        && settings
            .account_policy()
            .is_some_and(|(_, live)| live == offer.policy))
    .then_some(offer)
}

pub(super) fn verify_selection(
    source: &DraftSource<'_>,
    imap: &ImapAccount<'_>,
    offer: &AccountMailOffer,
    permissions: &AccountMailPermissions,
    deadline: Instant,
    current: impl Fn() -> bool,
) -> bool {
    if !bounded(offer) || !permissions.is_valid() {
        return false;
    }
    let same_policy = || {
        source
            .settings
            .account_policy()
            .is_some_and(|(_, live)| live == offer.policy)
    };
    if !current() || !same_policy() {
        return false;
    }
    if permissions.folders.iter().any(|choice| {
        imap.verify_private_folder(
            choice.folder.target(&choice.key),
            choice.folder.provider_id.as_deref(),
            deadline,
            &current,
        )
        .is_err()
    }) {
        return false;
    }
    if let Some(draft) = &permissions.draft {
        let access = if draft.write {
            Access::Write
        } else {
            Access::Read
        };
        if !imap
            .inspect_draft_folder(&draft.folder.path, access, deadline, &current)
            .is_ok_and(|(validity, provider, _)| {
                validity == draft.folder.uid_validity && provider == draft.folder.provider_id
            })
        {
            return false;
        }
    }
    current() && same_policy()
}

fn bounded(offer: &AccountMailOffer) -> bool {
    offer.is_valid() && serde_json::to_vec(offer).is_ok_and(|bytes| bytes.len() <= MAX_OFFER_BYTES)
}

pub(super) fn select(
    offer: &AccountMailOffer,
    fields: &mut BTreeMap<Cow<'_, str>, Cow<'_, str>>,
) -> Option<AccountMailPermissions> {
    if !bounded(offer) {
        return None;
    }
    let mut result = AccountMailPermissions::default();
    for (index, option) in offer.folders.iter().enumerate() {
        let name = format!("account-folder-{index}");
        match fields.remove(name.as_str()).as_deref() {
            Some("off") | None => {}
            Some(mode) => result.folders.push(AccountFolderChoice {
                rights: option.rights.selected(mode)?,
                ..option.clone()
            }),
        }
    }
    if let Some(value) = fields.remove("account-drafts")
        && value != "off"
    {
        let (index, mode) = value.split_once('-')?;
        let index = index.parse::<usize>().ok()?;
        let choice = offer.drafts.get(index)?;
        let (read, write) = match mode {
            "read" if choice.read => (true, false),
            "write" if choice.write => (false, true),
            "both" if choice.read && choice.write => (true, true),
            _ => return None,
        };
        result.draft = Some(AccountDraftChoice {
            folder: choice.folder.clone(),
            read,
            write,
        });
    }
    result.is_valid().then_some(result)
}

pub(super) fn render(offer: &AccountMailOffer, saved: Option<&MailSuggestions>) -> String {
    let saved = saved.filter(|saved| saved.policy == offer.policy);
    let mut html = String::new();
    if !offer.folders.is_empty() {
        html.push_str(r#"<fieldset class="mail-choice"><legend>Private mail folders</legend>"#);
        for (index, option) in offer.folders.iter().enumerate() {
            let id = format!("account-folder-{index}");
            let path = text(&option.folder.path);
            let Some(grants) = option
                .rights
                .selected("list")
                .and_then(|choice| choice.inbox())
            else {
                continue;
            };
            let listed = rights(&grants, false);
            let _ = write!(
                html,
                r#"<div><label for="{id}"><bdi>{path}</bdi></label><div id="{id}-help"><ul>{listed}</ul>"#,
            );
            if let Some(full) = option.rights.inbox() {
                let fields = search_fields(&full);
                if !fields.is_empty() {
                    let _ = write!(html, "<p>Field search covers {fields}.</p>");
                }
                if full.searches(SearchField::Body) {
                    html.push_str(
                        "<p>Full-text search also checks the plain text of messages.</p>",
                    );
                }
            }
            if option.rights.body {
                html.push_str("<p>Opening a message gives the app its plain text.</p>");
            }
            let _ = write!(
                html,
                r#"</div><select id="{id}" name="{id}" aria-describedby="{id}-help"><option value="off">No access</option>"#,
            );
            for (value, label) in [
                ("list", "List messages"),
                ("read", "List and open messages"),
                ("search", "List and search messages"),
                (
                    "read-search",
                    "List, search listed fields and open messages",
                ),
                (
                    "full",
                    "List, search including message bodies and open messages",
                ),
            ] {
                if let Some(rights) = option.rights.selected(value) {
                    let selected = saved.is_some_and(|saved| {
                        saved.selects_folder(&AccountFolderChoice {
                            rights,
                            ..option.clone()
                        })
                    });
                    let selected = if selected { " selected" } else { "" };
                    let _ = write!(
                        html,
                        r#"<option value="{value}"{selected}>{label}</option>"#
                    );
                }
            }
            html.push_str("</select></div>");
        }
        html.push_str("</fieldset>");
    }
    if !offer.drafts.is_empty() {
        html.push_str(
            r#"<fieldset class="mail-choice"><legend>Drafts</legend>
<p>Saving a draft never sends mail. The app can access only drafts managed by Ponsonby in the selected folder.</p>
<label for="account-drafts">Draft access and folder</label><select id="account-drafts" name="account-drafts"><option value="off">No access</option>"#,
        );
        for (index, option) in offer.drafts.iter().enumerate() {
            let path = text(&option.folder.path);
            for (read, write, mode, label) in [
                (true, false, "read", "Open drafts"),
                (false, true, "write", "Save drafts"),
                (true, true, "both", "Open and save drafts"),
            ] {
                if (!read || option.read) && (!write || option.write) {
                    let selected = saved.is_some_and(|saved| {
                        saved.selects_draft(&AccountDraftChoice {
                            folder: option.folder.clone(),
                            read,
                            write,
                        })
                    });
                    let selected = if selected { " selected" } else { "" };
                    let _ = write!(
                        html,
                        r#"<option value="{index}-{mode}"{selected}>{label} in {path}</option>"#,
                    );
                }
            }
        }
        html.push_str("</select></fieldset>");
    }
    html
}
