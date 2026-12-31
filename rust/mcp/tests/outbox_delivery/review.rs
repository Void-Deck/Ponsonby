// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, ENROLLMENT, EXPIRES, GRANT, HOLDER, MAIL_FROM_ACCEPTED, NOW, OTHER_HOLDER,
    PARENT_MESSAGE_ID, SECRET, SENDER, SMTP_BUDGET, Snapshot, TO, TemporaryDirectory, WATCHDOG,
    assert_no_connection, assert_state, endpoint, idle_listener, peer, through_data,
    without_blind_header,
};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use hyper::{Method, Request, Response, StatusCode};
use ponsonby_mcp::http::send_review::{ReviewLogin, ReviewOutcome, SendReview};
use ponsonby_mcp::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, ApprovalState, SmtpCredential, SubmissionOutcome,
};
use ponsonby_mcp::outbox::{Draft, encode, revision};
use tokio::time::timeout;

const TRUSTED_ORIGIN: &str = "https://login.example.invalid";
const TRUSTED_HOST: &str = "login.example.invalid";
const FOREIGN_ORIGIN: &str = "https://foreign.example.invalid";
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
static SECRET_A: [u8; 32] = *b"test-browser-key-A-fictional!!!!";
static SECRET_B: [u8; 32] = *b"test-browser-key-B-fictional!!!!";

fn login(now: i64) -> ReviewLogin<'static> {
    ReviewLogin {
        holder_id: HOLDER,
        browser_secret: &SECRET_A,
        origin: TRUSTED_ORIGIN,
        now,
    }
}

fn open(ledger: &ApprovalLedger, id: &ApprovalId, snapshot: &Snapshot) -> (SendReview, String) {
    let saved = snapshot.saved();
    let (review, response) =
        SendReview::open(ledger, id, login(NOW), || Some(snapshot.fresh(&saved)))
            .expect("open live pending review");
    (review, proof(response.body()).to_owned())
}

fn form(body: impl Into<Vec<u8>>) -> Request<Vec<u8>> {
    Request::builder()
        .method(Method::POST)
        .uri("/send-review")
        .header(HOST, TRUSTED_HOST)
        .header(ORIGIN, TRUSTED_ORIGIN)
        .header(CONTENT_TYPE, FORM_TYPE)
        .body(body.into())
        .unwrap()
}

fn confirmed(proof: &str) -> Request<Vec<u8>> {
    form(format!("confirm=yes&proof={proof}&decision=send"))
}

fn tags<'a>(body: &'a str, kind: &'a str) -> impl Iterator<Item = &'a str> {
    body.split('<').skip(1).filter_map(move |fragment| {
        let tag = fragment.split_once('>')?.0;
        tag.strip_prefix(kind)?
            .starts_with(char::is_whitespace)
            .then_some(tag)
    })
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    tag.split_ascii_whitespace().skip(1).find_map(|piece| {
        let (key, value) = piece.split_once('=')?;
        (key == name).then(|| value.trim_end_matches('/').trim_matches(['"', '\'']))
    })
}

fn proof(html: &str) -> &str {
    let mut matching =
        tags(html, "input").filter(|input| attribute(input, "name") == Some("proof"));
    let input = matching.next().expect("review has a proof field");
    assert!(matching.next().is_none());
    assert_eq!(attribute(input, "type"), Some("hidden"));
    let value = attribute(input, "value").expect("proof field has a value");
    assert_eq!(value.len(), 64);
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    value
}

fn with_text(key: &str, subject: &str, body: &str) -> Snapshot {
    let mut snapshot = Snapshot::new(key, "Initial synthetic subject");
    let draft = Draft {
        subject: subject.to_owned(),
        body: body.to_owned(),
        to: TO.map(str::to_owned).to_vec(),
        cc: vec![CC.to_owned()],
        bcc: BCC.map(str::to_owned).to_vec(),
    };
    snapshot.source = encode(SENDER, &snapshot.message_id, &draft).expect("encode fixture text");
    snapshot.wire_data = without_blind_header(&snapshot.source);
    snapshot.reference.revision = revision(&snapshot.source);
    snapshot
}

fn with_full_thread(mut snapshot: Snapshot) -> Snapshot {
    snapshot = snapshot.reply();
    let previous = format!("References: {PARENT_MESSAGE_ID}\r\n");
    let complete = format!(
        "References: <start@example.invalid>\r\n <middle@example.invalid>\r\n {PARENT_MESSAGE_ID}\r\n"
    );
    for bytes in [&mut snapshot.source, &mut snapshot.wire_data] {
        *bytes = std::str::from_utf8(bytes)
            .expect("synthetic reply MIME")
            .replace(&previous, &complete)
            .into_bytes();
    }
    snapshot.reference.revision = revision(&snapshot.source);
    snapshot
}

fn check_html_headers(response: &Response<String>) {
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response.headers()[CONTENT_TYPE].to_str().unwrap();
    assert_eq!(content_type.split(';').next(), Some("text/html"));
    assert!(
        response.headers()[CACHE_CONTROL]
            .to_str()
            .unwrap()
            .split(',')
            .any(|part| part.trim() == "no-store")
    );
    assert_eq!(response.headers()["referrer-policy"], "strict-origin");
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    let source_list = |directive: &str| {
        csp.split(';').find_map(|clause| {
            let mut words = clause.split_ascii_whitespace();
            (words.next() == Some(directive)).then(|| words.collect::<Vec<_>>())
        })
    };
    assert_eq!(source_list("default-src"), Some(vec!["'none'"]));
    for directive in [
        "script-src",
        "img-src",
        "connect-src",
        "frame-src",
        "object-src",
    ] {
        if let Some(sources) = source_list(directive) {
            assert_eq!(
                sources,
                ["'none'"],
                "{directive} must not bypass the restrictive default"
            );
        }
    }
    assert_eq!(source_list("frame-ancestors"), Some(vec!["'none'"]));
    assert_eq!(source_list("form-action"), Some(vec!["'self'"]));
}

fn recipient_group(html: &str, label: &str, successor: &str) -> (usize, usize) {
    let locate = |label: &str| {
        [format!(">{label}<"), format!(">{label}:<")]
            .into_iter()
            .filter_map(|pattern| html.find(&pattern))
            .min()
            .expect("visible recipient kind has a label")
    };
    (locate(label), locate(successor))
}

#[test]
fn preview_renders_escaped_full_message_and_browser_only_send_confirmation() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = with_full_thread(with_text(
        "rich-safe-review",
        "Re: <b>Invoice & notes</b>",
        "<script>alert(41)</script> first line\nNext line\twith tab\nEnd of reviewed body.",
    ));
    let id = snapshot.request(&mut ledger).unwrap();
    let saved = snapshot.saved();
    let (_, response) = SendReview::open(&ledger, &id, login(NOW), || Some(snapshot.fresh(&saved)))
        .expect("render same-folder exact approved snapshot");
    check_html_headers(&response);
    let html = response.body();
    let second = open(&ledger, &id, &snapshot).1;
    assert!(proof(html) != second);
    assert!(html.contains(SENDER));

    let (to, cc) = recipient_group(html, "To", "Cc");
    let (_, bcc) = recipient_group(html, "Cc", "Bcc");
    for address in TO {
        assert!(
            html[to..cc].contains(address),
            "To address rendered in its group"
        );
    }
    assert!(
        html[cc..bcc].contains(CC),
        "Cc address rendered in its group"
    );
    for address in BCC {
        assert!(
            html[bcc..].contains(address),
            "Bcc address explicitly visible"
        );
    }
    assert!(html.contains("&lt;b&gt;Invoice &amp; notes&lt;/b&gt;"));
    assert!(html.contains("&lt;script&gt;alert(41)&lt;/script&gt; first line"));
    let first = html.find("first line").expect("beginning of body");
    let next = html.find("Next line").expect("middle body line");
    let end = html.find("End of reviewed body.").expect("end of body");
    assert!(first < next && next < end);
    assert!(html[first..next].contains(['\n', '<']));
    assert!(html[next..end].contains("with tab"));
    assert!(html[next..end].contains(['\n', '<']));
    assert!(!html.contains("<script>"));
    assert!(html.to_ascii_lowercase().contains("reply"));
    let start = html
        .find("&lt;start@example.invalid&gt;")
        .expect("first thread reference");
    let middle = html
        .find("&lt;middle@example.invalid&gt;")
        .expect("middle thread reference");
    assert!(start < middle);
    assert!(html.matches("&lt;parent@example.invalid&gt;").count() >= 2);

    let mut forms = tags(html, "form");
    let form = forms.next().expect("review form");
    assert!(attribute(form, "method").is_some_and(|method| method.eq_ignore_ascii_case("post")));
    assert_eq!(attribute(form, "action"), Some("/send-review"));
    assert!(forms.next().is_none());
    let confirm = tags(html, "input")
        .find(|input| attribute(input, "name") == Some("confirm"))
        .expect("explicit confirmation control");
    assert_eq!(attribute(confirm, "type"), Some("checkbox"));
    assert_eq!(attribute(confirm, "value"), Some("yes"));
    assert!(
        !confirm
            .split_ascii_whitespace()
            .any(|field| field.trim_end_matches('/') == "checked" || field.starts_with("checked="))
    );
    assert!(html.contains("Send this message"));
    assert!(
        tags(html, "button").any(|button| attribute(button, "name") == Some("decision")
            && attribute(button, "value") == Some("decline"))
    );

    for private in [
        id.as_str(),
        snapshot.reference.request_id.as_str(),
        snapshot.reference.revision.as_str(),
        snapshot.message_id.as_str(),
        &snapshot.message_id[1..snapshot.message_id.len() - 1],
        HOLDER,
        snapshot.scope.connection_id.as_str(),
        snapshot.scope.mailbox_id.as_str(),
        ENROLLMENT,
        GRANT,
        SECRET,
        "X-Ponsonby-Reply",
        "fictional-smtp-session",
        std::str::from_utf8(&SECRET_A).unwrap(),
    ] {
        assert!(
            !html.contains(private),
            "preview disclosed a private fixture value"
        );
    }
    assert!(
        !html.contains(
            &SECRET_A
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ),
        "preview disclosed the browser secret in hexadecimal"
    );
    assert_state(&ledger, &id, ApprovalState::Pending);
}

#[test]
fn preview_refuses_wrong_holder_bad_browser_binding_and_changed_or_stale_evidence() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("bound-preview", "Original preview");
    let edited = Snapshot::new("bound-preview", "Edited after request");
    let id = snapshot.request(&mut ledger).unwrap();
    let zero = [0; 32];
    assert!(
        SendReview::open(
            &ledger,
            &id,
            ReviewLogin {
                holder_id: OTHER_HOLDER,
                ..login(NOW)
            },
            || panic!("wrong holder may not read the draft"),
        )
        .is_err()
    );
    for broken in [
        ReviewLogin {
            browser_secret: &zero,
            ..login(NOW)
        },
        ReviewLogin {
            origin: "http://login.example.invalid",
            ..login(NOW)
        },
        ReviewLogin {
            origin: "https://user@login.example.invalid",
            ..login(NOW)
        },
        ReviewLogin {
            origin: "https://login.example.invalid/path",
            ..login(NOW)
        },
    ] {
        let saved = snapshot.saved();
        assert!(
            SendReview::open(&ledger, &id, broken, || Some(snapshot.fresh(&saved))).is_err(),
            "invalid browser binding must not render a review"
        );
    }
    let saved = snapshot.saved();
    let edited_saved = edited.saved();
    assert!(SendReview::open(&ledger, &id, login(NOW), || None).is_err());
    assert!(
        SendReview::open(&ledger, &id, login(NOW), || Some(
            edited.fresh(&edited_saved)
        ))
        .is_err()
    );
    let extended = Snapshot::new("extended-freshness", "Longer pending review");
    let extended_saved = extended.saved();
    let extended_id = ledger
        .request(&extended.reference.revision, NOW + 600, || {
            Some(extended.fresh(&extended_saved))
        })
        .expect("approve long enough to isolate the preview freshness bound");
    for time in [NOW - 1, NOW + 300] {
        assert!(
            SendReview::open(&ledger, &extended_id, login(NOW), || {
                let mut evidence = extended.fresh(&extended_saved);
                evidence.now = time;
                Some(evidence)
            })
            .is_err(),
            "preview used evidence outside its freshness window"
        );
    }
    assert!(
        SendReview::open(&ledger, &extended_id, login(NOW), || {
            let mut evidence = extended.fresh(&extended_saved);
            evidence.now = NOW + 299;
            Some(evidence)
        })
        .is_ok()
    );
    assert!(
        SendReview::open(&ledger, &id, login(EXPIRES), || {
            let mut evidence = snapshot.fresh(&saved);
            evidence.now = EXPIRES;
            Some(evidence)
        })
        .is_err(),
        "expired approvals cannot be rendered"
    );
    assert_state(&ledger, &id, ApprovalState::Pending);
    assert_state(&ledger, &extended_id, ApprovalState::Pending);
}

#[test]
fn preview_refuses_misleading_message_controls_without_closing_the_request() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    for (key, body) in [
        ("bidi", "First line\nTotals \u{202e}42 refundable"),
        ("escape", "First line\nOutput \u{1b}[2J concealed"),
    ] {
        let snapshot = with_text(key, "Saved subject", body);
        let id = snapshot
            .request(&mut ledger)
            .expect("approval layer admits managed MIME");
        let saved = snapshot.saved();
        assert!(
            SendReview::open(&ledger, &id, login(NOW), || Some(snapshot.fresh(&saved))).is_err(),
            "preview rendered an unsafe {key} control"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
    }
}

#[tokio::test]
async fn malformed_http_and_forms_fail_before_freshness_or_smtp() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-http", "Validate the request before effects");
    let id = snapshot.request(&mut ledger).unwrap();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));

    let invalid_requests: [fn(&mut Request<Vec<u8>>); 11] = [
        |request| *request.method_mut() = Method::GET,
        |request| *request.uri_mut() = "/send-review?decision=send".parse().unwrap(),
        |request| *request.uri_mut() = "/another-route".parse().unwrap(),
        |request| {
            request.headers_mut().remove(HOST);
        },
        |request| {
            request
                .headers_mut()
                .insert(HOST, "foreign.example.invalid".parse().unwrap());
        },
        |request| {
            request
                .headers_mut()
                .append(HOST, TRUSTED_HOST.parse().unwrap());
        },
        |request| {
            request.headers_mut().remove(ORIGIN);
        },
        |request| {
            request
                .headers_mut()
                .insert(ORIGIN, FOREIGN_ORIGIN.parse().unwrap());
        },
        |request| {
            request
                .headers_mut()
                .append(ORIGIN, TRUSTED_ORIGIN.parse().unwrap());
        },
        |request| {
            request.headers_mut().remove(CONTENT_TYPE);
        },
        |request| {
            request
                .headers_mut()
                .insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        },
    ];
    for change in invalid_requests {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let mut request = confirmed(&proof);
        change(&mut request);
        assert!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &request,
                    || panic!("invalid request read draft"),
                    transport
                )
                .await
                .is_err()
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }

    let invalid_forms: [fn(&str) -> Vec<u8>; 13] = [
        |proof| format!("proof={proof}&decision=send").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=no").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=yes&confirm=yes").into_bytes(),
        |proof| format!("proof={proof}&decision=send&decision=decline&confirm=yes").into_bytes(),
        |proof| format!("proof={proof}&proof={proof}&decision=send&confirm=yes").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=yes&unrecognized=value").into_bytes(),
        |proof| format!("proof={proof}&decision=%73end&confirm=yes").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=yes&").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=yes+").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=yes{}", "x".repeat(257)).into_bytes(),
        |proof| format!("proof={proof}&decision=decline&confirm=no").into_bytes(),
        |proof| format!("proof={proof}&decision=send&confirm=\0yes").into_bytes(),
        |proof| {
            let mut body = format!("proof={proof}&decision=send&confirm=yes").into_bytes();
            body.push(0xff);
            body
        },
    ];
    for invalid_body in invalid_forms {
        let (review, proof) = open(&ledger, &id, &snapshot);
        assert!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &form(invalid_body(&proof)),
                    || panic!("invalid form read draft"),
                    transport,
                )
                .await
                .is_err()
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn other_previews_logins_origins_and_out_of_window_decisions_have_no_effect() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-bound", "One browser sign-in");
    let saved = snapshot.saved();
    let id = ledger
        .request(&snapshot.reference.revision, NOW + 600, || {
            Some(snapshot.fresh(&saved))
        })
        .expect("isolate browser age from request expiry");
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));

    let (first, first_proof) = open(&ledger, &id, &snapshot);
    let (_, other_proof) = open(&ledger, &id, &snapshot);
    assert!(first_proof != other_proof);
    assert!(
        first
            .decide(
                &mut ledger,
                login(NOW),
                &confirmed(&other_proof),
                || { panic!("separate preview proof read the draft") },
                transport
            )
            .await
            .is_err()
    );

    for changed in [
        ReviewLogin {
            holder_id: OTHER_HOLDER,
            ..login(NOW)
        },
        ReviewLogin {
            browser_secret: &SECRET_B,
            ..login(NOW)
        },
        ReviewLogin {
            origin: FOREIGN_ORIGIN,
            ..login(NOW)
        },
        login(NOW - 1),
        login(NOW + 300),
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let mut request = confirmed(&proof);
        if changed.origin == FOREIGN_ORIGIN {
            request
                .headers_mut()
                .insert(HOST, "foreign.example.invalid".parse().unwrap());
            request
                .headers_mut()
                .insert(ORIGIN, FOREIGN_ORIGIN.parse().unwrap());
        }
        assert!(
            review
                .decide(
                    &mut ledger,
                    changed,
                    &request,
                    || panic!("wrong browser read draft"),
                    transport
                )
                .await
                .is_err()
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn decline_needs_no_transport_or_fresh_read_and_closes_every_open_view() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    for (key, fields) in [
        ("decline", "decision=decline"),
        ("decline-confirmed", "confirm=yes&decision=decline"),
    ] {
        let snapshot = Snapshot::new(key, "Decline without starting SMTP");
        let id = snapshot.request(&mut ledger).unwrap();
        let (first, proof) = open(&ledger, &id, &snapshot);
        let (second, second_proof) = open(&ledger, &id, &snapshot);
        assert_eq!(
            first
                .decide(
                    &mut ledger,
                    login(NOW + 1),
                    &form(format!("{fields}&proof={proof}")),
                    || panic!("decline must not read the fresh draft"),
                    None,
                )
                .await,
            Ok(ReviewOutcome::Declined)
        );
        assert_state(&ledger, &id, ApprovalState::Declined);
        drop(ledger);
        ledger = database.reopen();

        let listener = idle_listener();
        let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        assert_eq!(
            second
                .decide(
                    &mut ledger,
                    login(NOW + 2),
                    &confirmed(&second_proof),
                    || { panic!("declined approval cannot read a fresh draft on replay") },
                    Some((&destination, &credential))
                )
                .await,
            Err(ApprovalError::Closed)
        );
        assert_no_connection(&listener);
        assert_state(&ledger, &id, ApprovalState::Declined);
    }
}

#[tokio::test]
async fn no_transport_and_changed_claim_evidence_cannot_start_submission() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();

    let snapshot = Snapshot::new("missing-transport", "Still pending without transport");
    let id = snapshot.request(&mut ledger).unwrap();
    let (review, proof) = open(&ledger, &id, &snapshot);
    let saved = snapshot.saved();
    assert!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &confirmed(&proof),
                || Some(snapshot.fresh(&saved)),
                None
            )
            .await
            .is_err()
    );
    assert_state(&ledger, &id, ApprovalState::Pending);

    for key in ["missing-grant", "changed-grant", "changed-message"] {
        let snapshot = Snapshot::new(key, "Approved message");
        let edited = Snapshot::new(key, "Different bytes");
        let saved = snapshot.saved();
        let edited_saved = edited.saved();
        let id = snapshot.request(&mut ledger).unwrap();
        let (review, proof) = open(&ledger, &id, &snapshot);
        let checked = std::cell::Cell::new(false);
        assert!(
            review.decide(&mut ledger, login(NOW), &confirmed(&proof), || {
                checked.set(true);
                match key {
                    "missing-grant" => None,
                    "changed-grant" => {
                        let mut fresh = snapshot.fresh(&saved);
                        fresh.grant_revision =
                            "ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0";
                        Some(fresh)
                    }
                    _ => Some(edited.fresh(&edited_saved)),
                }
            }, Some((&destination, &credential))).await.is_err()
        );
        assert!(
            checked.get(),
            "valid send reached the claim freshness check"
        );
        assert_no_connection(&listener);
        assert_state(&ledger, &id, ApprovalState::Invalidated);
    }
}

#[tokio::test]
async fn approved_browser_send_writes_exact_tls_envelope_and_data_once() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = with_full_thread(with_text(
        "browser-exact-send",
        "Re: Exact reviewed text",
        "First line\nBcc: body text, neither a header nor a recipient.\nLast line.",
    ));
    let id = snapshot.request(&mut ledger).unwrap();
    let (first, proof) = open(&ledger, &id, &snapshot);
    let (second, second_proof) = open(&ledger, &id, &snapshot);
    let saved = snapshot.saved();
    let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
    steps.extend([
        peer::Step::Reply(b"250 data accepted by fixture server\r\n"),
        peer::Step::CloseWithin(std::time::Duration::from_secs(2)),
    ]);
    let (port, recipient_peer) = peer::start(steps).await;
    let destination = endpoint(port, SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    assert_eq!(
        timeout(
            WATCHDOG,
            first.decide(
                &mut ledger,
                login(NOW + 1),
                &confirmed(&proof),
                || {
                    let mut fresh = snapshot.fresh(&saved);
                    fresh.now = NOW + 1;
                    Some(fresh)
                },
                Some((&destination, &credential)),
            )
        )
        .await
        .expect("covered SMTP exchange completed"),
        Ok(ReviewOutcome::Submitted(SubmissionOutcome::Accepted))
    );
    peer::finish(recipient_peer).await;
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::Accepted);

    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    assert_eq!(
        second
            .decide(
                &mut ledger,
                login(NOW + 2),
                &confirmed(&second_proof),
                || { panic!("consumed approval cannot read a draft again") },
                Some((&destination, &credential))
            )
            .await,
        Err(ApprovalError::Closed)
    );
    assert_no_connection(&listener);
    assert!(
        SendReview::open(&ledger, &id, login(NOW + 2), || {
            panic!("consumed approval cannot open another review")
        })
        .is_err()
    );
}

#[tokio::test]
async fn browser_reports_definite_rejection_and_unknown_after_data() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let cases: [(&str, Option<&[u8]>, SubmissionOutcome, ApprovalState); 2] = [
        (
            "browser-rejected",
            Some(b"554 not accepted\r\n"),
            SubmissionOutcome::Rejected,
            ApprovalState::Rejected,
        ),
        (
            "browser-unknown",
            None,
            SubmissionOutcome::Unknown,
            ApprovalState::OutcomeUnknown,
        ),
    ];
    for (key, reply, outcome, state) in cases {
        let snapshot = Snapshot::new(key, "Report the actual SMTP outcome");
        let id = snapshot.request(&mut ledger).unwrap();
        let (review, proof) = open(&ledger, &id, &snapshot);
        let saved = snapshot.saved();
        let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
        if let Some(reply) = reply {
            steps.extend([
                peer::Step::Reply(reply),
                peer::Step::CloseWithin(std::time::Duration::from_secs(2)),
            ]);
        }
        let (port, recipient_peer) = peer::start(steps).await;
        let destination = endpoint(port, SMTP_BUDGET);
        let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
        assert_eq!(
            timeout(
                WATCHDOG,
                review.decide(
                    &mut ledger,
                    login(NOW),
                    &confirmed(&proof),
                    || Some(snapshot.fresh(&saved)),
                    Some((&destination, &credential)),
                )
            )
            .await
            .expect("covered SMTP exchange completed"),
            Ok(ReviewOutcome::Submitted(outcome))
        );
        peer::finish(recipient_peer).await;
        drop(ledger);
        ledger = database.reopen();
        assert_state(&ledger, &id, state);
    }
}

#[tokio::test]
async fn literal_https_origins_require_the_exact_host_origin_and_port() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    for (key, origin, host) in [
        ("ipv4-origin", "https://192.0.2.15", "192.0.2.15"),
        ("ipv4-port", "https://192.0.2.15:8443", "192.0.2.15:8443"),
        ("ipv6-origin", "https://[2001:db8::15]", "[2001:db8::15]"),
        (
            "ipv6-port",
            "https://[2001:db8::15]:8443",
            "[2001:db8::15]:8443",
        ),
    ] {
        let snapshot = Snapshot::new(key, "Review through a literal HTTPS origin");
        let saved = snapshot.saved();
        let id = snapshot.request(&mut ledger).unwrap();
        let preview = |ledger: &ApprovalLedger| {
            let (review, response) = SendReview::open(
                ledger,
                &id,
                ReviewLogin {
                    origin,
                    ..login(NOW)
                },
                || Some(snapshot.fresh(&saved)),
            )
            .expect("canonical literal HTTPS origin can preview");
            (review, proof(response.body()).to_owned())
        };
        let wrong_host = host
            .strip_suffix(":8443")
            .map_or_else(|| format!("{host}:8443"), str::to_owned);
        let wrong_origin = format!("https://{wrong_host}");
        for (submitted_host, submitted_origin) in
            [(wrong_host.as_str(), origin), (host, wrong_origin.as_str())]
        {
            let (review, proof) = preview(&ledger);
            let mut request = form(format!("proof={proof}&decision=decline"));
            request
                .headers_mut()
                .insert(HOST, submitted_host.parse().unwrap());
            request
                .headers_mut()
                .insert(ORIGIN, submitted_origin.parse().unwrap());
            assert!(
                review
                    .decide(
                        &mut ledger,
                        ReviewLogin {
                            origin,
                            ..login(NOW)
                        },
                        &request,
                        || panic!("decline must not read the fresh draft"),
                        None,
                    )
                    .await
                    .is_err()
            );
            assert_state(&ledger, &id, ApprovalState::Pending);
        }

        let (review, proof) = preview(&ledger);
        let mut request = form(format!("proof={proof}&decision=decline"));
        request.headers_mut().insert(HOST, host.parse().unwrap());
        request
            .headers_mut()
            .insert(ORIGIN, origin.parse().unwrap());
        assert_eq!(
            review
                .decide(
                    &mut ledger,
                    ReviewLogin {
                        origin,
                        ..login(NOW)
                    },
                    &request,
                    || panic!("decline must not read the fresh draft"),
                    None,
                )
                .await,
            Ok(ReviewOutcome::Declined)
        );
        assert_state(&ledger, &id, ApprovalState::Declined);
    }
}
