// SPDX-License-Identifier: AGPL-3.0-only

//! Bind an unsent forward to its qualified source without adding thread headers.

use ring::hmac;

use super::{Draft, DraftAssociation, Mailbox, Outbox, SaveOutcome, message};

pub(crate) struct ForwardDraft<'outbox, 'authority> {
    outbox: &'outbox Outbox<'authority>,
    draft: Draft,
    association: DraftAssociation,
}

impl<'authority> Outbox<'authority> {
    pub(crate) fn prepare_forward(
        &self,
        original: &str,
        headers: &[u8],
        default_subject: bool,
        mut draft: Draft,
    ) -> Option<ForwardDraft<'_, 'authority>> {
        let fields = if headers == b"\r\n" {
            Vec::new()
        } else {
            message::original_fields(headers)?
        };
        let subject = match fields.as_slice() {
            [] => None,
            [field] if field.get_key_raw().eq_ignore_ascii_case(b"Subject") => Some(field),
            _ => return None,
        };
        if default_subject {
            draft.subject = message::prefixed_subject(subject, "Fwd:")?;
        }
        if !message::valid_subject(&draft.subject) {
            return None;
        }
        message::unique_recipients(&mut draft, None)?;

        // The marker identifies the source version without storing a reusable reference.
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let mut binding = hmac::Context::with_key(&key);
        binding.update(b"ponsonby/outbox/forward/v1\0");
        binding.update(original.as_bytes());
        binding.update(b"\0");
        binding.update(headers);
        Some(ForwardDraft {
            outbox: self,
            draft,
            association: DraftAssociation::Forward(message::hex(binding.sign().as_ref())),
        })
    }
}

impl ForwardDraft<'_, '_> {
    pub(crate) fn save(
        self,
        mailbox: &mut dyn Mailbox,
        request_id: &str,
        reference: Option<&str>,
        expected_revision: Option<&str>,
    ) -> SaveOutcome {
        self.outbox.save_version(
            mailbox,
            request_id,
            &self.draft,
            &self.association,
            reference,
            expected_revision,
        )
    }
}
