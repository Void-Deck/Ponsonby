// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use ponsonby_mcp::session_ledger::calendar_consent::{
    Approval, CalendarConsent, CalendarOption, CalendarPermissions, CalendarSelection,
    CalendarTarget, ConsentError, ConsentVerifier, Exchange, HolderBinding, MailChoice, Review,
    SeparateListOffer,
};

// RFC 7636 Appendix B supplies the independent S256 pair.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT_PROOF: &str = "verified-client-fixture";
const NOW: i64 = 1_800_000_000;

fn opaque(prefix: &str, length: usize) -> String {
    format!("{prefix}{}", "A".repeat(length - prefix.len()))
}

fn binding() -> HolderBinding {
    HolderBinding {
        holder: "holder-fixture".into(),
        connection: "connection-fixture".into(),
        mailbox: "holder@example.invalid".into(),
        policy_revision: "policy-fixture".into(),
        client_id: "client-fixture".into(),
        resource: "https://resource.example.invalid/mcp".into(),
        redirect_uri: "https://client.example.invalid/approved".into(),
    }
}

fn combined_option() -> CalendarOption {
    CalendarOption {
        id: opaque("combined", 32),
        name: "Fictional private calendar".into(),
        target: CalendarTarget {
            enrollment: opaque("calendar", 43),
            collection: "private_calendar".into(),
            combined: true,
        },
        ceiling: CalendarPermissions {
            availability: true,
            details: true,
            location: true,
            write: true,
            delete: true,
            task_read: true,
            task_write: true,
            task_delete: true,
            task_categories: true,
        },
    }
}

fn event_option() -> CalendarOption {
    CalendarOption {
        id: opaque("events", 32),
        name: "Fictional appointments".into(),
        target: CalendarTarget {
            enrollment: opaque("calendar", 43),
            collection: "private_events".into(),
            combined: false,
        },
        ceiling: CalendarPermissions {
            availability: true,
            details: true,
            location: true,
            write: true,
            delete: true,
            ..CalendarPermissions::default()
        },
    }
}

fn separate_list_offer() -> SeparateListOffer {
    SeparateListOffer {
        enrollment: opaque("stock_lists", 43),
        write: true,
        delete: true,
    }
}

struct Transaction {
    review_id: String,
    browser_proof: String,
    code: String,
    session_id: String,
}

impl Transaction {
    fn new(label: &str) -> Self {
        Self {
            review_id: opaque(&format!("review_{label}"), 43),
            browser_proof: format!("browser_proof_{label}"),
            code: opaque(&format!("code_{label}"), 43),
            session_id: opaque(&format!("session_{label}"), 43),
        }
    }

    fn review(&self, now: i64, option: &CalendarOption) -> Review {
        Review {
            id: self.review_id.clone(),
            expires_at: now + 300,
            challenge: CHALLENGE.into(),
            options: vec![option.clone()],
            reviewed_choice: None,
            separate_lists: None,
        }
    }

    fn approval<'a>(
        &'a self,
        now: i64,
        calendar: CalendarSelection<'a>,
        mail: MailChoice,
    ) -> Approval<'a> {
        Approval {
            review_id: &self.review_id,
            browser_proof: &self.browser_proof,
            calendar,
            mail,
            code: &self.code,
            code_expires_at: now + 60,
        }
    }

    fn exchange(&self, now: i64) -> Exchange<'_> {
        Exchange {
            code: &self.code,
            code_verifier: VERIFIER,
            client_proof: CLIENT_PROOF,
            session_id: &self.session_id,
            session_expires_at: now + 120,
        }
    }
}

struct VerifiedEvidence<'a> {
    browser: &'a Transaction,
    holder: Option<HolderBinding>,
    client: Option<HolderBinding>,
    calendar: Option<CalendarOption>,
    separate_lists: Option<SeparateListOffer>,
}

impl<'a> VerifiedEvidence<'a> {
    fn new(browser: &'a Transaction, option: Option<&CalendarOption>) -> Self {
        Self {
            browser,
            holder: Some(binding()),
            client: Some(binding()),
            calendar: option.cloned(),
            separate_lists: None,
        }
    }
    fn with_stock_offer(mut self, offer: SeparateListOffer) -> Self {
        self.separate_lists = Some(offer);
        self
    }
}

impl ConsentVerifier for VerifiedEvidence<'_> {
    fn verify_holder(&self, review_id: &str, proof: &str) -> Option<HolderBinding> {
        if review_id == self.browser.review_id && proof == self.browser.browser_proof {
            return self.holder.clone();
        }
        None
    }

    fn verify_client(&self, proof: &str) -> Option<HolderBinding> {
        if proof == CLIENT_PROOF {
            return self.client.clone();
        }
        None
    }

    fn calendar(&self, target: &CalendarTarget) -> Option<CalendarOption> {
        self.calendar
            .as_ref()
            .filter(|option| &option.target == target)
            .cloned()
    }

    fn separate_lists(&self, offer: &SeparateListOffer) -> Option<SeparateListOffer> {
        self.separate_lists
            .as_ref()
            .filter(|current| current.enrollment == offer.enrollment)
            .cloned()
    }
}

fn selected(option: &CalendarOption, permissions: CalendarPermissions) -> CalendarSelection<'_> {
    CalendarSelection::Selected {
        option_id: &option.id,
        permissions,
    }
}

fn consent() -> CalendarConsent {
    CalendarConsent::new(binding()).expect("valid synthetic registration")
}

fn allow(
    consent: &mut CalendarConsent,
    now: i64,
    transaction: &Transaction,
    option: &CalendarOption,
    permissions: CalendarPermissions,
) {
    let mut review = transaction.review(now, option);
    let mut evidence = VerifiedEvidence::new(transaction, Some(option));
    let stock_offer = permissions.task_read.then(separate_list_offer);
    evidence.separate_lists = stock_offer.clone();
    review.separate_lists = stock_offer.clone();
    consent.review(now, review).expect("register review");
    let approved = consent
        .allow(
            now,
            transaction.approval(now, selected(option, permissions), MailChoice::Preserve),
            &evidence,
        )
        .expect("approve reviewed permissions");
    assert!(approved.withdraw_separate_lists == stock_offer);
}

fn establish_calendar(
    consent: &mut CalendarConsent,
    now: i64,
    transaction: &Transaction,
    option: &CalendarOption,
    permissions: CalendarPermissions,
) {
    allow(consent, now, transaction, option, permissions);
    let exchange_at = now + 1;
    let mut evidence = VerifiedEvidence::new(transaction, Some(option));
    evidence.separate_lists = permissions.task_read.then(separate_list_offer);
    consent
        .exchange(exchange_at, transaction.exchange(exchange_at), &evidence)
        .expect("exchange initial calendar grant");
}

fn assert_calendar(
    consent: &CalendarConsent,
    now: i64,
    transaction: &Transaction,
    option: &CalendarOption,
    expected: CalendarPermissions,
) {
    let (target, permissions) = consent
        .calendar_for(now, &transaction.session_id)
        .expect("live exchanged calendar grant");
    assert!(target == &option.target, "calendar identity changed");
    assert!(permissions == expected, "calendar permissions differ");
}

#[test]
fn review_and_approval_wait_for_exchange_and_fresh_option_ids_do_not_matter() {
    let transaction = Transaction::new("initial");
    let displayed = combined_option();
    let mut fresh = displayed.clone();
    fresh.id = opaque("fresh", 32);
    let evidence = VerifiedEvidence::new(&transaction, Some(&fresh));
    let rights = CalendarPermissions {
        availability: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();

    consent
        .review(NOW, transaction.review(NOW, &displayed))
        .expect("register review");
    assert!(consent.calendar_for(NOW, &transaction.session_id).is_none());
    let approved = consent
        .allow(
            NOW + 1,
            transaction.approval(NOW + 1, selected(&displayed, rights), MailChoice::Preserve),
            &evidence,
        )
        .expect("fresh option IDs belong to another review");
    assert!(approved.withdraw_separate_lists.is_none());
    assert!(
        consent
            .calendar_for(NOW + 1, &transaction.session_id)
            .is_none()
    );
    consent
        .exchange(NOW + 2, transaction.exchange(NOW + 2), &evidence)
        .expect("exchange code");
    assert_calendar(&consent, NOW + 2, &transaction, &displayed, rights);
    assert!(consent.mail_blocked(&transaction.session_id));
}

#[test]
fn task_and_appointment_deletion_are_independent_explicit_choices() {
    let option = combined_option();
    let tasks_only = CalendarPermissions {
        task_read: true,
        task_write: true,
        task_delete: true,
        task_categories: true,
        ..CalendarPermissions::default()
    };
    let appointments_only = CalendarPermissions {
        details: true,
        location: true,
        write: true,
        delete: true,
        ..CalendarPermissions::default()
    };
    for (label, rights) in [("tasks", tasks_only), ("events", appointments_only)] {
        let transaction = Transaction::new(label);
        let mut consent = consent();
        establish_calendar(&mut consent, NOW, &transaction, &option, rights);
        assert_calendar(&consent, NOW + 1, &transaction, &option, rights);
    }
}

#[test]
fn permission_dependencies_and_reviewed_ceiling_cannot_be_bypassed() {
    let combined = combined_option();
    let events = event_option();
    let mut older = combined.clone();
    older.ceiling.task_categories = false;
    let mut capped = events.clone();
    capped.ceiling.location = false;
    let empty = CalendarPermissions::default();
    let cases = [
        (
            "location requires details",
            &combined,
            CalendarPermissions {
                location: true,
                ..empty
            },
        ),
        (
            "appointment edits require details",
            &combined,
            CalendarPermissions {
                write: true,
                ..empty
            },
        ),
        (
            "appointment deletion requires appointment edits",
            &combined,
            CalendarPermissions {
                details: true,
                delete: true,
                task_read: true,
                task_write: true,
                task_delete: true,
                task_categories: true,
                ..empty
            },
        ),
        (
            "task edits require task read",
            &combined,
            CalendarPermissions {
                details: true,
                write: true,
                task_write: true,
                ..empty
            },
        ),
        (
            "task deletion requires task edits",
            &combined,
            CalendarPermissions {
                details: true,
                write: true,
                delete: true,
                task_read: true,
                task_delete: true,
                task_categories: true,
                ..empty
            },
        ),
        (
            "only a combined calendar can grant task read",
            &events,
            CalendarPermissions {
                task_read: true,
                ..empty
            },
        ),
        (
            "categories require task read",
            &combined,
            CalendarPermissions {
                task_categories: true,
                ..empty
            },
        ),
        (
            "older pages cannot grant categories",
            &older,
            CalendarPermissions {
                task_read: true,
                task_categories: true,
                ..empty
            },
        ),
        (
            "holder choice must stay inside the reviewed ceiling",
            &capped,
            CalendarPermissions {
                details: true,
                location: true,
                ..empty
            },
        ),
    ];
    for (rule, option, permissions) in cases {
        let transaction = Transaction::new("invalid");
        let current = if option.ceiling.task_read && !option.ceiling.task_categories {
            &combined
        } else {
            option
        };
        let mut evidence = VerifiedEvidence::new(&transaction, Some(current));
        let mut review = transaction.review(NOW, option);
        if option.ceiling.task_categories {
            let offer = separate_list_offer();
            evidence.separate_lists = Some(offer.clone());
            review.separate_lists = Some(offer);
        }
        let mut consent = consent();
        consent.review(NOW, review).expect("register valid ceiling");
        let approval =
            transaction.approval(NOW, selected(option, permissions), MailChoice::Preserve);
        assert!(consent.allow(NOW, approval, &evidence).is_err(), "{rule}");
        assert_eq!(
            consent.exchange(NOW + 1, transaction.exchange(NOW + 1), &evidence),
            Err(ConsentError::Rejected),
            "{rule} installed a pending code",
        );
    }
}

#[test]
fn task_access_requires_the_reviewed_and_current_stock_task_offer() {
    let option = combined_option();
    let full_stock_offer = separate_list_offer();
    let read_only = SeparateListOffer {
        write: false,
        delete: false,
        ..full_stock_offer.clone()
    };
    let edit_only = SeparateListOffer {
        delete: false,
        ..full_stock_offer.clone()
    };
    let read = CalendarPermissions {
        task_read: true,
        task_categories: true,
        ..CalendarPermissions::default()
    };
    let edit = CalendarPermissions {
        task_write: true,
        ..read
    };
    let delete = CalendarPermissions {
        task_delete: true,
        ..edit
    };
    let cases = [
        (
            "no reviewed stock offer",
            None,
            Some(&full_stock_offer),
            read,
        ),
        (
            "stock offer disappeared",
            Some(&full_stock_offer),
            None,
            read,
        ),
        (
            "stock offer permits reading only",
            Some(&read_only),
            Some(&read_only),
            edit,
        ),
        (
            "stock offer permits editing only",
            Some(&edit_only),
            Some(&edit_only),
            delete,
        ),
    ];

    for (rule, displayed_offer, current_offer, requested) in cases {
        let transaction = Transaction::new("stock_offer");
        let mut review = transaction.review(NOW, &option);
        review.separate_lists = displayed_offer.cloned();
        let mut evidence = VerifiedEvidence::new(&transaction, Some(&option));
        evidence.separate_lists = current_offer.cloned();
        let mut consent = consent();
        consent
            .review(NOW, review)
            .expect("register the reviewed stock offer");
        let approval =
            transaction.approval(NOW + 1, selected(&option, requested), MailChoice::Preserve);
        assert!(
            consent.allow(NOW + 1, approval, &evidence).is_err(),
            "{rule}"
        );
        assert_eq!(
            consent.exchange(NOW + 2, transaction.exchange(NOW + 2), &evidence),
            Err(ConsentError::Rejected),
            "{rule} installed a pending code",
        );
    }
}

#[test]
fn rechecking_or_abandoning_a_review_preserves_the_previous_decision() {
    let option = combined_option();
    let issued = Transaction::new("issued");
    let pending = Transaction::new("pending");
    let abandoned = Transaction::new("abandoned");
    let initial = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let extended = CalendarPermissions {
        write: true,
        ..initial
    };
    let mut consent = consent();
    establish_calendar(&mut consent, NOW, &issued, &option, initial);

    allow(&mut consent, NOW + 2, &pending, &option, extended);
    let mut abandoned_review = abandoned.review(NOW + 3, &option);
    let separate = separate_list_offer();
    abandoned_review.separate_lists = Some(separate.clone());
    consent
        .review(NOW + 3, abandoned_review)
        .expect("open a fresh page without confirming it");
    assert_calendar(&consent, NOW + 3, &issued, &option, initial);

    let mut stale_browser = VerifiedEvidence::new(&abandoned, Some(&option));
    let mut changed_list_policy = separate;
    changed_list_policy.delete = false;
    stale_browser.separate_lists = Some(changed_list_policy);
    let stale_off = abandoned.approval(NOW + 4, CalendarSelection::Off, MailChoice::KeepOff);
    assert_eq!(
        consent.allow(NOW + 4, stale_off, &stale_browser).err(),
        Some(ConsentError::Stale),
    );
    assert_calendar(&consent, NOW + 4, &issued, &option, initial);

    consent
        .exchange(
            NOW + 5,
            pending.exchange(NOW + 5),
            &VerifiedEvidence::new(&pending, Some(&option)),
        )
        .expect("unconfirmed and refused pages leave the pending code intact");
    assert_calendar(&consent, NOW + 5, &pending, &option, extended);
}

#[test]
fn immediate_narrowing_does_not_activate_additions_until_exchange() {
    let option = combined_option();
    let prior = Transaction::new("prior");
    let reconnect = Transaction::new("reconnect");
    let initial = CalendarPermissions {
        availability: true,
        details: true,
        location: true,
        task_read: true,
        task_write: true,
        task_delete: true,
        task_categories: true,
        ..CalendarPermissions::default()
    };
    let retained = CalendarPermissions {
        details: true,
        task_read: true,
        task_write: true,
        task_categories: true,
        ..CalendarPermissions::default()
    };
    let requested = CalendarPermissions {
        write: true,
        delete: true,
        ..retained
    };
    let mut consent = consent();
    establish_calendar(&mut consent, NOW, &prior, &option, initial);

    allow(&mut consent, NOW + 2, &reconnect, &option, requested);
    assert_calendar(&consent, NOW + 2, &prior, &option, retained);
    assert!(
        consent
            .calendar_for(NOW + 2, &reconnect.session_id)
            .is_none()
    );
    consent
        .exchange(
            NOW + 3,
            reconnect.exchange(NOW + 3),
            &VerifiedEvidence::new(&reconnect, Some(&option))
                .with_stock_offer(separate_list_offer()),
        )
        .expect("exchange narrowed and expanded grant");
    assert_calendar(&consent, NOW + 3, &reconnect, &option, requested);
}

#[test]
fn switching_withdraws_both_components_before_the_new_target_is_active() {
    let old = combined_option();
    let replacement = event_option();
    let prior = Transaction::new("prior");
    let switch = Transaction::new("switch");
    let after_switch = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();
    establish_calendar(&mut consent, NOW, &prior, &old, old.ceiling);
    assert_calendar(&consent, NOW + 1, &prior, &old, old.ceiling);

    allow(&mut consent, NOW + 2, &switch, &replacement, after_switch);
    assert!(consent.calendar_for(NOW + 2, &prior.session_id).is_none());
    assert!(consent.calendar_for(NOW + 2, &switch.session_id).is_none());

    consent
        .exchange(
            NOW + 3,
            switch.exchange(NOW + 3),
            &VerifiedEvidence::new(&switch, Some(&replacement)),
        )
        .expect("exchange for the new calendar");
    assert_calendar(&consent, NOW + 3, &switch, &replacement, after_switch);
    assert!(consent.calendar_for(NOW + 3, &prior.session_id).is_none());
}

#[test]
fn explicit_off_and_all_unchecked_immediately_withdraw_existing_calendar_access() {
    let option = combined_option();
    for explicit_off in [true, false] {
        let prior = Transaction::new("prior");
        let change = Transaction::new("change");
        let evidence = VerifiedEvidence::new(&change, Some(&option));
        let mut consent = consent();
        establish_calendar(&mut consent, NOW, &prior, &option, option.ceiling);
        let mut review = change.review(NOW + 2, &option);
        review.reviewed_choice = Some(option.id.clone());
        consent
            .review(NOW + 2, review)
            .expect("open reviewed calendar");
        let selection = if explicit_off {
            CalendarSelection::Off
        } else {
            selected(&option, CalendarPermissions::default())
        };
        consent
            .allow(
                NOW + 3,
                change.approval(NOW + 3, selection, MailChoice::Preserve),
                &evidence,
            )
            .expect("turn off calendar access");
        assert!(consent.calendar_for(NOW + 3, &prior.session_id).is_none());
        consent
            .exchange(NOW + 4, change.exchange(NOW + 4), &evidence)
            .expect("exchange a connection without a calendar");
        assert!(consent.calendar_for(NOW + 4, &change.session_id).is_none());
    }
}

#[test]
fn confirming_an_off_choice_on_the_combined_offer_retires_only_the_scoped_separate_lists() {
    let option = combined_option();
    let transaction = Transaction::new("retire");
    let separate = separate_list_offer();
    let mut evidence = VerifiedEvidence::new(&transaction, Some(&option));
    evidence.separate_lists = Some(separate.clone());
    let mut review = transaction.review(NOW, &option);
    review.separate_lists = Some(separate.clone());
    let mut consent = consent();
    consent
        .review(NOW, review)
        .expect("register combined and category offer");

    let approved = consent
        .allow(
            NOW + 1,
            transaction.approval(NOW + 1, CalendarSelection::Off, MailChoice::Preserve),
            &evidence,
        )
        .expect("confirm the page without granting calendar access");
    assert!(approved.withdraw_separate_lists.as_ref() == Some(&separate));
    assert!(
        consent
            .calendar_for(NOW + 1, &transaction.session_id)
            .is_none()
    );
}

#[test]
fn approval_requires_the_exact_review_and_verified_holder_binding() {
    let option = combined_option();
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let binding_fields = [
        "holder",
        "connection",
        "mailbox",
        "policy revision",
        "client",
        "resource",
        "redirect",
    ];
    let changed_bindings = [
        HolderBinding {
            holder: "other-holder".into(),
            ..binding()
        },
        HolderBinding {
            connection: "other-connection".into(),
            ..binding()
        },
        HolderBinding {
            mailbox: "other@example.invalid".into(),
            ..binding()
        },
        HolderBinding {
            policy_revision: "other-policy".into(),
            ..binding()
        },
        HolderBinding {
            client_id: "other-client".into(),
            ..binding()
        },
        HolderBinding {
            resource: "https://resource.example.invalid/other".into(),
            ..binding()
        },
        HolderBinding {
            redirect_uri: "https://client.example.invalid/other".into(),
            ..binding()
        },
    ];
    for (field, changed) in binding_fields.into_iter().zip(changed_bindings) {
        let prior = Transaction::new("prior");
        let request = Transaction::new("request");
        let mut consent = consent();
        establish_calendar(&mut consent, NOW, &prior, &option, rights);
        consent
            .review(NOW + 2, request.review(NOW + 2, &option))
            .expect("register new review");
        let mut evidence = VerifiedEvidence::new(&request, Some(&option));
        evidence.holder = Some(changed);
        let approval = request.approval(NOW + 3, CalendarSelection::Off, MailChoice::KeepOff);
        let error = consent.allow(NOW + 3, approval, &evidence).err();
        assert!(error.is_some(), "accepted changed {field}");
        if field == "policy revision" {
            assert_eq!(error, Some(ConsentError::Stale));
        }
        assert_calendar(&consent, NOW + 3, &prior, &option, rights);
    }

    let request = Transaction::new("request");
    let other_tab = Transaction::new("other_tab");
    let mut consent = consent();
    consent
        .review(NOW, request.review(NOW, &option))
        .expect("register exact review");
    let evidence = VerifiedEvidence::new(&request, Some(&option));
    let mut approval = request.approval(NOW + 1, selected(&option, rights), MailChoice::Preserve);
    approval.browser_proof = &other_tab.browser_proof;
    assert_eq!(
        consent.allow(NOW + 1, approval, &evidence).err(),
        Some(ConsentError::Rejected),
    );
}

#[test]
fn exact_reviewed_option_and_fresh_calendar_identity_name_and_ceiling_are_required() {
    let option = combined_option();
    let mut replacement = option.clone();
    replacement.target.collection = "replacement_collection".into();
    let mut renamed = option.clone();
    renamed.name = "Renamed private calendar".into();
    let mut narrowed = option.clone();
    narrowed.ceiling.location = false;
    let rights = CalendarPermissions {
        details: true,
        location: true,
        ..CalendarPermissions::default()
    };
    for (rule, current) in [
        ("same-name replacement", Some(replacement)),
        ("renamed calendar", Some(renamed)),
        ("reduced ceiling", Some(narrowed)),
        ("lost provider eligibility", None),
    ] {
        let transaction = Transaction::new("stale");
        let mut consent = consent();
        consent
            .review(NOW, transaction.review(NOW, &option))
            .expect("register review");
        let evidence = VerifiedEvidence::new(&transaction, current.as_ref());
        let approval =
            transaction.approval(NOW + 1, selected(&option, rights), MailChoice::Preserve);
        assert_eq!(
            consent.allow(NOW + 1, approval, &evidence).err(),
            Some(ConsentError::Stale),
            "{rule}"
        );
    }

    let events = event_option();
    let transaction = Transaction::new("forged_option");
    let mut consent = consent();
    let mut review = transaction.review(NOW, &option);
    review.options.push(events.clone());
    review.reviewed_choice = Some(option.id.clone());
    consent
        .review(NOW, review)
        .expect("register exact reviewed choice");
    let evidence = VerifiedEvidence::new(&transaction, Some(&events));
    let approval = transaction.approval(NOW + 1, selected(&events, rights), MailChoice::Preserve);
    assert!(consent.allow(NOW + 1, approval, &evidence).is_err());
}

#[test]
fn wrong_client_binding_code_and_pkce_leave_the_genuine_exchange_available() {
    let option = combined_option();
    let transaction = Transaction::new("pending");
    let mut evidence = VerifiedEvidence::new(&transaction, Some(&option));
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();
    allow(&mut consent, NOW, &transaction, &option, rights);

    for changed in [
        HolderBinding {
            holder: "other-holder".into(),
            ..binding()
        },
        HolderBinding {
            connection: "another-connection".into(),
            ..binding()
        },
        HolderBinding {
            mailbox: "other@example.invalid".into(),
            ..binding()
        },
        HolderBinding {
            client_id: "other-client".into(),
            ..binding()
        },
        HolderBinding {
            redirect_uri: "https://client.example.invalid/other".into(),
            ..binding()
        },
        HolderBinding {
            resource: "https://resource.example.invalid/other".into(),
            ..binding()
        },
    ] {
        evidence.client = Some(changed);
        assert_eq!(
            consent.exchange(NOW + 1, transaction.exchange(NOW + 1), &evidence),
            Err(ConsentError::Rejected),
        );
    }
    evidence.client = Some(binding());
    let unknown_code = opaque("other_code", 43);
    let unrelated_verifier = opaque("different_verifier", 43);
    let invalid_verifiers = [unrelated_verifier.as_str(), CHALLENGE, "short"];
    for code_verifier in invalid_verifiers {
        let mut exchange = transaction.exchange(NOW + 2);
        exchange.code_verifier = code_verifier;
        assert!(consent.exchange(NOW + 2, exchange, &evidence).is_err());
    }
    let mut exchange = transaction.exchange(NOW + 3);
    exchange.code = &unknown_code;
    assert_eq!(
        consent.exchange(NOW + 3, exchange, &evidence),
        Err(ConsentError::Rejected)
    );
    assert!(
        consent
            .calendar_for(NOW + 3, &transaction.session_id)
            .is_none()
    );

    consent
        .exchange(NOW + 4, transaction.exchange(NOW + 4), &evidence)
        .expect("bad credentials and PKCE do not consume the decision");
    assert_calendar(&consent, NOW + 4, &transaction, &option, rights);
}

#[test]
fn authentic_exchange_that_loses_eligibility_cannot_be_revived() {
    let option = combined_option();
    let mut narrowed = option.clone();
    narrowed.ceiling.location = false;
    let mut replaced = option.clone();
    replaced.target.enrollment = opaque("other_enrollment", 43);
    let rights = CalendarPermissions {
        details: true,
        location: true,
        ..CalendarPermissions::default()
    };
    for (cause, current) in [
        ("provider denial", None),
        ("same collection in another enrollment", Some(replaced)),
        ("revoked provider right", Some(narrowed)),
    ] {
        let transaction = Transaction::new("denied");
        let mut consent = consent();
        allow(&mut consent, NOW, &transaction, &option, rights);

        let unavailable = VerifiedEvidence::new(&transaction, current.as_ref());
        assert_eq!(
            consent.exchange(NOW + 1, transaction.exchange(NOW + 1), &unavailable),
            Err(ConsentError::Rejected),
            "{cause}",
        );
        let recovered = VerifiedEvidence::new(&transaction, Some(&option));
        assert_eq!(
            consent.exchange(NOW + 2, transaction.exchange(NOW + 2), &recovered),
            Err(ConsentError::Rejected),
            "{cause} left a usable code after recovery",
        );
        assert!(
            consent
                .calendar_for(NOW + 2, &transaction.session_id)
                .is_none()
        );
    }
}

#[test]
fn a_refused_exchange_retires_its_code_and_preserves_a_later_review() {
    let option = event_option();
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    for stale_link in [false, true] {
        let active = Transaction::new("expiring_session");
        let pending = Transaction::new("pending");
        let later = Transaction::new("later_review");
        let mut consent = consent();
        if stale_link {
            establish_calendar(&mut consent, NOW, &active, &option, rights);
        }
        // The first session expires at NOW + 121 and the pending code at NOW + 160.
        allow(&mut consent, NOW + 100, &pending, &option, rights);
        consent
            .review(NOW + 122, later.review(NOW + 122, &option))
            .expect("register a new review while the previous code is unexpired");

        let unavailable = VerifiedEvidence::new(&pending, stale_link.then_some(&option));
        assert_eq!(
            consent.exchange(NOW + 123, pending.exchange(NOW + 123), &unavailable),
            Err(ConsentError::Rejected),
        );
        let recovered = VerifiedEvidence::new(&pending, Some(&option));
        assert_eq!(
            consent.exchange(NOW + 124, pending.exchange(NOW + 124), &recovered),
            Err(ConsentError::Rejected),
        );
        assert!(
            consent
                .calendar_for(NOW + 124, &pending.session_id)
                .is_none()
        );

        let fresh = VerifiedEvidence::new(&later, Some(&option));
        let approval = later.approval(NOW + 125, selected(&option, rights), MailChoice::Preserve);
        consent
            .allow(NOW + 125, approval, &fresh)
            .expect("the refusal must preserve the independently enrolled review");
        consent
            .exchange(NOW + 126, later.exchange(NOW + 126), &fresh)
            .expect("exchange the later review’s approved code");
        assert_calendar(&consent, NOW + 126, &later, &option, rights);
    }
}

#[test]
fn task_exchange_retires_the_code_when_the_stock_offer_no_longer_covers_it() {
    let option = combined_option();
    let offered = separate_list_offer();
    let different_enrollment = SeparateListOffer {
        enrollment: opaque("replacement_stock_lists", 43),
        ..offered.clone()
    };
    let read_only = SeparateListOffer {
        write: false,
        delete: false,
        ..offered.clone()
    };
    let edit_only = SeparateListOffer {
        delete: false,
        ..offered.clone()
    };
    let rights = CalendarPermissions {
        task_read: true,
        task_write: true,
        task_delete: true,
        task_categories: true,
        ..CalendarPermissions::default()
    };

    for (cause, stock_offer) in [
        ("stock enrollment gone", None),
        ("different stock enrollment", Some(different_enrollment)),
        ("stock editing removed", Some(read_only)),
        ("stock deletion removed", Some(edit_only)),
    ] {
        let transaction = Transaction::new("stock_changed");
        let mut consent = consent();
        allow(&mut consent, NOW, &transaction, &option, rights);

        let mut evidence = VerifiedEvidence::new(&transaction, Some(&option));
        evidence.separate_lists = stock_offer;
        assert_eq!(
            consent.exchange(NOW + 1, transaction.exchange(NOW + 1), &evidence),
            Err(ConsentError::Rejected),
            "{cause}",
        );
        assert!(
            consent
                .calendar_for(NOW + 1, &transaction.session_id)
                .is_none(),
            "{cause} activated calendar access",
        );

        let recovered = evidence.with_stock_offer(offered.clone());
        assert_eq!(
            consent.exchange(NOW + 2, transaction.exchange(NOW + 2), &recovered),
            Err(ConsentError::Rejected),
            "{cause} left a usable code after recovery",
        );
        assert!(
            consent
                .calendar_for(NOW + 2, &transaction.session_id)
                .is_none()
        );
    }
}

#[test]
fn replay_requires_correct_pkce_and_revokes_the_original_issued_session() {
    let option = event_option();
    let original = Transaction::new("original");
    let replay_attempt = Transaction::new("replay_attempt");
    let evidence = VerifiedEvidence::new(&original, Some(&option));
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();
    allow(&mut consent, NOW, &original, &option, rights);
    consent
        .exchange(NOW + 1, original.exchange(NOW + 1), &evidence)
        .expect("exchange original code");

    let mut replay = replay_attempt.exchange(NOW + 2);
    replay.code = &original.code;
    replay.code_verifier = CHALLENGE;
    assert_eq!(
        consent.exchange(NOW + 2, replay, &evidence),
        Err(ConsentError::Rejected)
    );
    assert_calendar(&consent, NOW + 2, &original, &option, rights);

    let mut replay = replay_attempt.exchange(NOW + 3);
    replay.code = &original.code;
    assert_eq!(
        consent.exchange(NOW + 3, replay, &evidence),
        Err(ConsentError::Replay)
    );
    assert!(
        consent
            .calendar_for(NOW + 3, &original.session_id)
            .is_none()
    );
    assert!(
        consent
            .calendar_for(NOW + 3, &replay_attempt.session_id)
            .is_none()
    );
}

#[test]
fn reviews_are_single_use_and_both_deadlines_are_exclusive() {
    let option = event_option();
    let transaction = Transaction::new("deadlines");
    let expired = Transaction::new("expired_review");
    let evidence = VerifiedEvidence::new(&transaction, Some(&option));
    let expired_evidence = VerifiedEvidence::new(&expired, Some(&option));
    let mut expiry_only = consent();
    let rights = CalendarPermissions {
        availability: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();
    consent
        .review(NOW, transaction.review(NOW, &option))
        .expect("review within five minutes");
    assert!(
        consent
            .review(NOW + 1, transaction.review(NOW + 1, &option))
            .is_err()
    );
    expiry_only
        .review(NOW + 1, expired.review(NOW + 1, &option))
        .expect("register second review");

    let approval_at = NOW + 299;
    let approval =
        transaction.approval(approval_at, selected(&option, rights), MailChoice::Preserve);
    consent
        .allow(approval_at, approval, &evidence)
        .expect("review is valid before expiry");
    let duplicate = transaction.approval(approval_at, CalendarSelection::Off, MailChoice::KeepOff);
    assert_eq!(
        consent.allow(approval_at, duplicate, &evidence).err(),
        Some(ConsentError::Stale)
    );

    let review_deadline = NOW + 301;
    let approval = expired.approval(
        review_deadline,
        selected(&option, rights),
        MailChoice::Preserve,
    );
    assert_eq!(
        expiry_only
            .allow(review_deadline, approval, &expired_evidence)
            .err(),
        Some(ConsentError::Stale),
    );

    let code_deadline = approval_at + 60;
    assert_eq!(
        consent.exchange(
            code_deadline,
            transaction.exchange(code_deadline),
            &evidence
        ),
        Err(ConsentError::Rejected),
    );
    assert!(
        consent
            .calendar_for(code_deadline, &transaction.session_id)
            .is_none()
    );
}

#[test]
fn adapter_cannot_register_a_review_or_code_beyond_its_maximum_lifetime() {
    let option = event_option();
    let transaction = Transaction::new("long_lifetime");
    let evidence = VerifiedEvidence::new(&transaction, Some(&option));
    let mut consent = consent();
    let mut review = transaction.review(NOW, &option);
    review.expires_at += 1;
    assert_eq!(consent.review(NOW, review), Err(ConsentError::Invalid));

    consent
        .review(NOW + 1, transaction.review(NOW + 1, &option))
        .expect("register within the maximum lifetime");
    let mut approval = transaction.approval(NOW + 2, CalendarSelection::Off, MailChoice::Preserve);
    approval.code_expires_at += 1;
    assert_eq!(
        consent.allow(NOW + 2, approval, &evidence).err(),
        Some(ConsentError::Invalid),
    );
    assert_eq!(
        consent.exchange(NOW + 3, transaction.exchange(NOW + 3), &evidence),
        Err(ConsentError::Rejected),
    );
}

#[test]
fn session_expiry_and_expired_code_replay_do_not_share_a_deadline() {
    let option = event_option();
    let transaction = Transaction::new("session_expiry");
    let replay_attempt = Transaction::new("expired_code");
    let evidence = VerifiedEvidence::new(&transaction, Some(&option));
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();
    allow(&mut consent, NOW, &transaction, &option, rights);
    let exchange_at = NOW + 59;
    let exchange = transaction.exchange(exchange_at);
    let session_deadline = exchange.session_expires_at;
    consent
        .exchange(exchange_at, exchange, &evidence)
        .expect("code works before expiry");

    let mut replay = replay_attempt.exchange(NOW + 60);
    replay.code = &transaction.code;
    assert_eq!(
        consent.exchange(NOW + 60, replay, &evidence),
        Err(ConsentError::Rejected)
    );
    assert_calendar(
        &consent,
        session_deadline - 1,
        &transaction,
        &option,
        rights,
    );
    assert!(
        consent
            .calendar_for(session_deadline, &transaction.session_id)
            .is_none()
    );
}

#[test]
fn newer_approval_supersedes_pending_additions_and_revocation_stops_a_linked_exchange() {
    let option = combined_option();
    let active = Transaction::new("active");
    let superseded = Transaction::new("superseded");
    let reconnect = Transaction::new("reconnect");
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let additions = CalendarPermissions {
        write: true,
        ..rights
    };
    let mut consent = consent();
    establish_calendar(&mut consent, NOW, &active, &option, rights);
    allow(&mut consent, NOW + 2, &superseded, &option, additions);
    allow(&mut consent, NOW + 3, &reconnect, &option, additions);
    assert_eq!(
        consent.exchange(
            NOW + 4,
            superseded.exchange(NOW + 4),
            &VerifiedEvidence::new(&superseded, Some(&option)),
        ),
        Err(ConsentError::Rejected),
    );
    assert_calendar(&consent, NOW + 4, &active, &option, rights);
    consent.revoke(&active.session_id);
    assert!(consent.calendar_for(NOW + 4, &active.session_id).is_none());
    assert_eq!(
        consent.exchange(
            NOW + 5,
            reconnect.exchange(NOW + 5),
            &VerifiedEvidence::new(&reconnect, Some(&option)),
        ),
        Err(ConsentError::Rejected),
    );
    assert!(
        consent
            .calendar_for(NOW + 5, &reconnect.session_id)
            .is_none()
    );
}

#[test]
fn mail_off_applies_immediately_and_allow_mail_only_applies_to_new_session() {
    let option = event_option();
    let initial = Transaction::new("mail_allowed");
    let block = Transaction::new("block_mail");
    let preserve = Transaction::new("preserve_mail_off");
    let allow_again = Transaction::new("allow_again");
    let rights = CalendarPermissions {
        details: true,
        ..CalendarPermissions::default()
    };
    let mut consent = consent();

    for (index, (transaction, mail)) in [
        (&initial, MailChoice::AllowMail),
        (&block, MailChoice::KeepOff),
        (&preserve, MailChoice::Preserve),
        (&allow_again, MailChoice::AllowMail),
    ]
    .into_iter()
    .enumerate()
    {
        let now = NOW + [0, 3, 6, 9][index];
        let evidence = VerifiedEvidence::new(transaction, Some(&option));
        consent
            .review(now, transaction.review(now, &option))
            .expect("register review");
        consent
            .allow(
                now + 1,
                transaction.approval(now + 1, selected(&option, rights), mail),
                &evidence,
            )
            .expect("record the independent mail restriction");
        assert!(consent.mail_blocked(&transaction.session_id));
        if index == 1 {
            assert!(consent.mail_blocked(&initial.session_id));
            assert_calendar(&consent, now + 1, &initial, &option, rights);
        }
        if index == 3 {
            assert!(consent.mail_blocked(&preserve.session_id));
        }

        consent
            .exchange(now + 2, transaction.exchange(now + 2), &evidence)
            .expect("exchange new session");
        assert_eq!(
            consent.mail_blocked(&transaction.session_id),
            matches!(index, 1 | 2)
        );
        assert_calendar(&consent, now + 2, transaction, &option, rights);
    }
    assert!(consent.mail_blocked(&preserve.session_id));
}
