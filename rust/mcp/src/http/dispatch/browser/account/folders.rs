// SPDX-License-Identifier: AGPL-3.0-only

//! Review metadata for the signed-in account using its verified IMAP login.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write, time::Instant};

use super::super::page::{rights, search_fields, text};
use crate::{
    account_folders::{
        AccountDraftChoice, AccountFolder, AccountFolderChoice, AccountMailOffer,
        AccountMailPermissions, DraftCreation, FolderPolicy, MAX_FOLDERS, SEPARATE_DRAFTS,
        Submission,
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
    sending_enabled: bool,
    sent_filing_enabled: bool,
) -> Option<AccountMailOffer> {
    let settings = &source?.settings;
    let (mut policy, version) = settings.account_policy()?;
    let exclusions = settings.account_exclusions(imap.username, &policy, history)?;
    let mut offer = AccountMailOffer {
        policy: version,
        folders: Vec::new(),
        drafts: Vec::new(),
        creation: None,
        owner_choices: policy.owner_choices,
        submission: None,
    };

    let mut drafts = Vec::new();
    let claimed = !settings.can_attempt_draft_creation(imap.username)?;
    let saved = if policy.owner_choices {
        settings.saved_draft_destinations(imap.username, history)?
    } else {
        Vec::new()
    };
    let previously_used = saved
        .iter()
        .any(|folder| folder.path.eq_ignore_ascii_case(SEPARATE_DRAFTS));
    if policy.drafts.create
        && policy.drafts.write
        && !claimed
        && !previously_used
        && imap.draft_folder_absent(SEPARATE_DRAFTS, deadline, &current)
    {
        offer.creation = Some(if policy.drafts.read {
            DraftCreation::OpenAndSave
        } else {
            DraftCreation::Save
        });
    }
    let mut dedicated = claimed || previously_used;
    if policy.owner_choices {
        let mut candidates = imap
            .personal_folder_paths(deadline, &current)
            .unwrap_or_default();
        candidates.sort_by_key(|(_, drafts_role)| !drafts_role);
        // Check prior bindings even when LIST omits them. Exact discovery
        // verifies the same identity before offering a previously used path.
        for folder in &saved {
            if !folder.path.eq_ignore_ascii_case(SEPARATE_DRAFTS)
                && !policy.drafts.folders.contains(&folder.path)
            {
                policy.drafts.folders.push(folder.path.clone());
            }
        }
        for (path, drafts_role) in candidates {
            if path.eq_ignore_ascii_case(SEPARATE_DRAFTS) {
                // A pre-existing private destination still needs exact inspection
                // and explicit approval. Never infer ownership from the name.
                offer.creation = None;
                dedicated |= path == SEPARATE_DRAFTS;
                continue;
            }
            if !drafts_role
                && policy.folders.len() < MAX_FOLDERS
                && let Some(rule) = FolderPolicy::discovered(&path)
            {
                policy.folders.push(rule);
            }
            if policy.drafts.folders.len() < MAX_FOLDERS && !policy.drafts.folders.contains(&path) {
                policy.drafts.folders.push(path);
            }
        }
    }
    let existing = (policy.drafts.create && dedicated).then_some(SEPARATE_DRAFTS);
    for path in existing
        .into_iter()
        .chain(policy.drafts.folders.iter().map(String::as_str))
        .take(MAX_FOLDERS)
    {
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
        let folder = AccountFolder {
            path: path.to_owned(),
            uid_validity,
            provider_id,
        };
        if saved.iter().any(|prior| prior.aliases(&folder)) && !saved.contains(&folder) {
            continue;
        }
        if claimed
            && path == SEPARATE_DRAFTS
            && !settings.confirms_draft_creation(imap.username, &folder)
        {
            continue;
        }
        drafts.push(AccountDraftChoice {
            folder,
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

    if sending_enabled && offer.offers_send_requests() {
        offer.submission = Some(Submission::Submit);
        if !bounded(&offer) {
            offer.submission = None;
        } else if sent_filing_enabled
            && let Ok(sent) = imap.discover_sent_folder(deadline, &current)
        {
            offer.submission = Some(Submission::SubmitAndFile(sent));
            if !bounded(&offer) {
                offer.submission = Some(Submission::Submit);
            }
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
                || !policy.owner_choices
                    && drafts.iter().any(|option| option.folder.overlaps(&folder))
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

pub(super) fn create(
    source: &DraftSource<'_>,
    imap: &ImapAccount<'_>,
    offer: &AccountMailOffer,
    requested: DraftCreation,
    deadline: Instant,
    current: impl Fn() -> bool,
    reserve: impl FnOnce() -> Option<String>,
) -> Option<AccountDraftChoice> {
    let settings = &source.settings;
    let read = requested == DraftCreation::OpenAndSave;
    let authorized = || {
        current()
            && settings.account_policy().is_some_and(|(policy, version)| {
                version == offer.policy
                    && policy.drafts.create
                    && policy.drafts.write
                    && (!read || policy.drafts.read)
            })
    };
    let mut reservation = None;
    let (uid_validity, provider_id, _) = imap
        .create_draft_folder(SEPARATE_DRAFTS, deadline, authorized, || {
            reservation = reserve();
            reservation.is_some()
        })
        .ok()?;
    let folder = AccountFolder {
        path: SEPARATE_DRAFTS.to_owned(),
        uid_validity,
        provider_id,
    };
    settings.confirm_draft_creation(imap.username, &reservation?, &folder)?;
    authorized().then_some(AccountDraftChoice {
        folder,
        read,
        write: true,
    })
}

pub(super) fn bounded(offer: &AccountMailOffer) -> bool {
    offer.is_valid() && serde_json::to_vec(offer).is_ok_and(|bytes| bytes.len() <= MAX_OFFER_BYTES)
}

pub(super) fn select(
    offer: &AccountMailOffer,
    fields: &mut BTreeMap<Cow<'_, str>, Cow<'_, str>>,
) -> Option<(AccountMailPermissions, Option<DraftCreation>)> {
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
        if let Some(mode) = value.strip_prefix("create-") {
            let creation = match mode {
                "write" => DraftCreation::Save,
                "both" => DraftCreation::OpenAndSave,
                _ => return None,
            };
            return (offer.creation?.permits(creation) && result.is_valid())
                .then_some((result, Some(creation)));
        }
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
    result.is_valid().then_some((result, None))
}

pub(super) const UNAVAILABLE: &str = "<p>Draft access is unavailable. Ponsonby could not verify a private folder for drafts. You can still connect without drafts.</p>";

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
    if !offer.drafts.is_empty() || offer.creation.is_some() {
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
        if let Some(creation) = offer.creation {
            let _ = write!(
                html,
                r#"<option value="create-write">Create {SEPARATE_DRAFTS} and save drafts</option>"#
            );
            if creation == DraftCreation::OpenAndSave {
                let _ = write!(
                    html,
                    r#"<option value="create-both">Create {SEPARATE_DRAFTS} and open and save drafts</option>"#
                );
            }
        }
        html.push_str("</select>");
        if offer.creation.is_some() {
            let _ = write!(
                html,
                "<p>If you choose to create {SEPARATE_DRAFTS}, selecting Allow access adds that private folder to this mailbox. It stays there if you disconnect.</p>"
            );
        }
        html.push_str("</fieldset>");
    } else {
        html.push_str(UNAVAILABLE);
    }
    html
}
