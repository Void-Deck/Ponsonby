// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::outbox::{
    Draft, SaveOutcome, decode, encode, legacy_revision, marker_key, message_id, operation_id,
    revision,
};

use super::{
    assert_draft,
    peer::{ENROLLMENT, FROM, KEY, Ledger, NativeDraft, RecordingMailbox, core, draft, scope, uid},
    saved,
};

fn long_unicode_draft() -> Draft {
    Draft {
        subject: "Résumé 🦉, Q4? ".repeat(12).trim_end().into(),
        body: "Café 🦉\n".repeat(12),
        to: Vec::new(),
        cc: Vec::new(),
        bcc: Vec::new(),
    }
}

#[test]
fn released_draft_bytes_identities_and_revisions_remain_compatible() {
    assert_eq!(marker_key(&KEY), MARKER_KEY);

    for (vector, draft) in VECTORS
        .iter()
        .zip([draft("Quarterly status"), long_unicode_draft()])
    {
        let id = operation_id(&KEY, ENROLLMENT, vector.request).expect("valid operation ID");
        assert_eq!(id, vector.operation_id);
        let marker = message_id(&MARKER_KEY, &scope(), vector.operation_id)
            .expect("valid native Message-ID");
        assert_eq!(marker, vector.message_id);
        let encoded = encode(FROM, vector.message_id, &draft).expect("encodable draft");
        assert_eq!(
            encoded,
            vector.source.as_bytes(),
            "wire for {}",
            vector.request
        );
        assert_eq!(revision(vector.source.as_bytes()), vector.revision);
        assert_eq!(
            legacy_revision(FROM, vector.message_id, vector.source.as_bytes()).as_deref(),
            Some(vector.legacy_revision)
        );
        let decoded = decode(FROM, vector.message_id, vector.source.as_bytes())
            .expect("release 312 message decodes");
        assert_draft(&decoded, &draft);
    }
}

#[test]
fn decodes_only_the_expected_plain_text_draft_identity() {
    let vector = &VECTORS[0];
    let wire = vector.source;
    assert!(
        decode(
            "unexpected@example.invalid",
            vector.message_id,
            wire.as_bytes()
        )
        .is_none()
    );
    assert!(decode(FROM, VECTORS[1].message_id, wire.as_bytes()).is_none());
    for altered in [
        wire.replace("text/plain", "text/html"),
        wire.replace(
            "Content-Transfer-Encoding: base64",
            "Content-Transfer-Encoding: 8bit",
        ),
        wire.replace("Zml", "*ml"),
        wire.replace(
            "To: one@example.invalid,",
            "To: one@example.invalid,\r\nTo: unexpected@example.invalid,",
        ),
    ] {
        assert_ne!(altered, wire);
        assert!(decode(FROM, vector.message_id, altered.as_bytes()).is_none());
    }
}

#[test]
fn encoding_enforces_the_released_byte_and_recipient_limits() {
    let mut draft = draft("At the limit");
    let message_id = VECTORS[0].message_id;
    draft.body = "é".repeat(16_384);
    draft.to = (0..25)
        .map(|index| format!("to-{index}@example.invalid"))
        .collect();
    draft.cc = (0..25)
        .map(|index| format!("cc-{index}@example.invalid"))
        .collect();
    draft.bcc = (0..25)
        .map(|index| format!("bcc-{index}@example.invalid"))
        .collect();
    let source = encode(FROM, message_id, &draft).expect("released per-field bounds are accepted");
    assert_draft(&decode(FROM, message_id, &source).unwrap(), &draft);
    draft.body.push('x');
    assert!(encode(FROM, message_id, &draft).is_none());
    draft.body.pop();
    draft.bcc.push("one-too-many@example.invalid".into());
    assert!(encode(FROM, message_id, &draft).is_none());
}

struct ReleasedVector {
    request: &'static str,
    operation_id: &'static str,
    message_id: &'static str,
    revision: &'static str,
    legacy_revision: &'static str,
    source: &'static str,
}

// Generated through the public Outbox functions from release 312 (cd15e2ee845f98beeaac63c6c70e77d1b1690d68).
const MARKER_KEY: [u8; 32] = [
    0xf4, 0x58, 0x8f, 0xca, 0x93, 0x66, 0x64, 0x2b, 0x51, 0xb1, 0x2f, 0x27, 0x86, 0x55, 0x8b, 0xb5,
    0x17, 0xde, 0xe6, 0x51, 0x2d, 0xae, 0x21, 0xe0, 0xe9, 0x8b, 0x2e, 0x40, 0x57, 0x8f, 0x88, 0x35,
];
const VECTORS: [ReleasedVector; 2] = [
    ReleasedVector {
        request: "draft-fixture-001",
        operation_id: "iJdH5xNzYZvI0VSbjUzDyLUT-wcUvknhghYtBgfQc78",
        message_id: "<49b7dd23c6530e11f0ea1429827c35bab4b0645bf603fa7a53fdb2347245e17f@ponsonby.invalid>",
        revision: "81dfbb956662ccf1d0dc708ad7d8424f86f0008578cf3c2460d1b6e23b4bdc6b",
        legacy_revision: "81dfbb956662ccf1d0dc708ad7d8424f86f0008578cf3c2460d1b6e23b4bdc6b",
        source: concat!(
            "From: sender@example.invalid\r\n",
            "To: one@example.invalid,\r\n",
            " two@example.invalid\r\n",
            "Cc: copy@example.invalid\r\n",
            "Bcc: blind@example.invalid\r\n",
            "Subject: =?UTF-8?B?UXVhcnRlcmx5IHN0YXR1cw==?=\r\n",
            "Message-ID: <49b7dd23c6530e11f0ea1429827c35bab4b0645bf603fa7a53fdb2347245e17f@ponsonby.invalid>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "Zmlyc3QNCnNlY29uZAp0aGlyZA1maW5hbA==\r\n",
        ),
    },
    ReleasedVector {
        request: "draft-fixture-002",
        operation_id: "3507kQ7PLHcsXUA2G3Qpa9WUBzC157-EwJ995zS8oM8",
        message_id: "<1fbb7949e109ac99890f3fc6f5c457283fc6216016b946c2419128aee9a76b62@ponsonby.invalid>",
        revision: "2d43b54dfea13d14984bfb1158d7c39288ad434e50f6b946e46bac3467749434",
        legacy_revision: "86847cb945a3b8674e8bf688e826836970280c8549c66a0ee43de014ac6ae910",
        source: concat!(
            "From: sender@example.invalid\r\n",
            "Subject: =?UTF-8?B?UsOpc3Vtw6kg8J+miSwgUTQ/IFLDqXN1bcOpIPCfpoksIFE0PyBS?=\r\n",
            " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFI=?=\r\n",
            " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFI=?=\r\n",
            " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFI=?=\r\n",
            " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFI=?=\r\n",
            " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/?=\r\n",
            "Message-ID: <1fbb7949e109ac99890f3fc6f5c457283fc6216016b946c2419128aee9a76b62@ponsonby.invalid>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: text/plain; charset=UTF-8\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "Q2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNhZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNh\r\n",
            "ZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNhZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbD\r\n",
            "qSDwn6aJCkNhZsOpIPCfpokK\r\n",
        ),
    },
];

#[test]
fn an_original_retry_reopens_a_legacy_draft_at_its_exact_recorded_uid() {
    let vector = &VECTORS[1];
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    let native_uid = uid(87);
    let legacy = legacy_native_message();
    mailbox.drafts.insert(native_uid, legacy.clone());
    ledger.remember_original(
        vector.operation_id,
        vector.legacy_revision,
        Some(native_uid),
    );

    assert_ne!(LEGACY_UNICODE_WIRE, vector.source);
    assert_eq!(
        revision(LEGACY_UNICODE_WIRE.as_bytes()),
        vector.legacy_revision
    );
    let draft = long_unicode_draft();
    let (reference, prior_revision) =
        saved(core(&ledger).save(&mut mailbox, vector.request, &draft, None, None));
    assert_eq!(prior_revision, vector.legacy_revision);
    let opened = core(&ledger)
        .open(&mut mailbox, &reference)
        .expect("original handle reopens the legacy native draft");
    assert_eq!(opened.revision, prior_revision);
    assert_draft(&opened.draft, &draft);
    assert_eq!(mailbox.drafts[&native_uid], legacy);
    assert_eq!(mailbox.appends, 0);

    mailbox.drafts.remove(&native_uid);
    mailbox.drafts.insert(uid(88), legacy);
    assert!(core(&ledger).open(&mut mailbox, &reference).is_none());
    assert!(!matches!(
        core(&ledger).save(&mut mailbox, vector.request, &draft, None, None),
        SaveOutcome::Saved { .. }
    ));
    assert_eq!(mailbox.appends, 0);
}

#[test]
fn legacy_retry_without_recorded_appenduid_cannot_promote_an_exact_native_copy() {
    let vector = &VECTORS[1];
    let ledger = Ledger::new();
    let mut mailbox = RecordingMailbox::new();
    mailbox.drafts.insert(uid(87), legacy_native_message());
    ledger.remember_original(vector.operation_id, vector.legacy_revision, None);

    assert!(matches!(
        core(&ledger).save(
            &mut mailbox,
            vector.request,
            &long_unicode_draft(),
            None,
            None
        ),
        SaveOutcome::Unknown
    ));
    assert!(matches!(
        core(&ledger).reconcile(&mut mailbox, vector.request),
        SaveOutcome::Unknown
    ));
    assert_eq!(mailbox.appends, 0);
    assert_eq!(ledger.confirmations.get(), 0);
    assert_eq!(mailbox.drafts.len(), 1);
}

fn legacy_native_message() -> NativeDraft {
    NativeDraft {
        source: LEGACY_UNICODE_WIRE.as_bytes().to_vec(),
        flags: vec!["\\Draft".into()],
    }
}

// Captured from the public Outbox at c6918993770969914d989d6b4d2a654c943a39f7.
const LEGACY_UNICODE_WIRE: &str = concat!(
    "From: sender@example.invalid\r\n",
    "Subject: =?UTF-8?B?UsOpc3Vtw6kg8J+miSwgUTQ/IFLDqXN1bcOpIPCfpoksIFE0PyBSw6lzdW0=?=\r\n",
    " =?UTF-8?B?w6kg8J+miSwgUTQ/IFLDqXN1bcOpIPCfpoksIFE0PyBSw6lzdW3DqSDwn6aJ?=\r\n",
    " =?UTF-8?B?LCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFLDqXN1bcOpIPCfpoksIFE0PyBS?=\r\n",
    " =?UTF-8?B?w6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwgUTQ/IFLDqXN1bcOp?=\r\n",
    " =?UTF-8?B?IPCfpoksIFE0PyBSw6lzdW3DqSDwn6aJLCBRND8gUsOpc3Vtw6kg8J+miSwg?=\r\n",
    " =?UTF-8?B?UTQ/?=\r\n",
    "Message-ID: <1fbb7949e109ac99890f3fc6f5c457283fc6216016b946c2419128aee9a76b62@ponsonby.invalid>\r\n",
    "MIME-Version: 1.0\r\n",
    "Content-Type: text/plain; charset=UTF-8\r\n",
    "Content-Transfer-Encoding: base64\r\n",
    "\r\n",
    "Q2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNhZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNh\r\n",
    "ZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbDqSDwn6aJCkNhZsOpIPCfpokKQ2Fmw6kg8J+miQpDYWbD\r\n",
    "qSDwn6aJCkNhZsOpIPCfpokK\r\n",
);
