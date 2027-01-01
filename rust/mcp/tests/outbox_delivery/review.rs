// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    BCC, CC, ENROLLMENT, EXPIRES, GRANT, HOLDER, MAIL_FROM_ACCEPTED, NOW, OTHER_HOLDER,
    PARENT_MESSAGE_ID, SECRET, SENDER, SMTP_BUDGET, Snapshot, TO, TemporaryDirectory, WATCHDOG,
    assert_no_connection, assert_state, chat, endpoint, idle_listener, peer, through_data,
    without_blind_header,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use hyper::{Method, Request, Response, StatusCode};
use ponsonby_mcp::http::send_review::{ReviewLogin, ReviewOutcome, SendReview};
use ponsonby_mcp::outbox::approval::chat::Passkey;
use ponsonby_mcp::outbox::approval::{
    ApprovalError, ApprovalId, ApprovalLedger, ApprovalState, Cancellation, ReviewStamp,
    SmtpCredential, SubmissionOutcome,
};
use ponsonby_mcp::outbox::{Draft, encode, revision};
use ring::digest::{SHA256, digest};
use ring::signature::{EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::cell::Cell;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;

const TRUSTED_ORIGIN: &str = "https://review.example.test";
const TRUSTED_HOST: &str = "review.example.test";
const FOREIGN_ORIGIN: &str = "https://foreign.example.invalid";
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
static SECRET_A: [u8; 32] = *b"test-browser-key-A-fictional!!!!";
static SECRET_B: [u8; 32] = *b"test-browser-key-B-fictional!!!!";

pub(super) fn login(now: i64) -> ReviewLogin<'static> {
    ReviewLogin {
        holder_id: HOLDER,
        browser_secret: &SECRET_A,
        origin: TRUSTED_ORIGIN,
        paired_key: browser_key().public_key().as_ref(),
        passkey: chat::PASSKEY,
        now,
    }
}

pub(super) fn browser_key() -> &'static EcdsaKeyPair {
    static KEY: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KEY.get_or_init(chat::holder_key)
}

pub(super) fn open(
    ledger: &ApprovalLedger,
    id: &ApprovalId,
    snapshot: &Snapshot,
) -> (SendReview, BrowserProof) {
    open_as(ledger, id, snapshot, login(NOW))
}

fn open_as(
    ledger: &ApprovalLedger,
    id: &ApprovalId,
    snapshot: &Snapshot,
    login: ReviewLogin<'_>,
) -> (SendReview, BrowserProof) {
    let saved = snapshot.saved();
    let now = login.now;
    let live = || {
        let mut fresh = snapshot.fresh(&saved);
        fresh.now = now;
        Some(fresh)
    };
    let stamp = ledger.review(id, login.holder_id, live).unwrap();
    let (review, response) =
        SendReview::open(ledger, id, login, live).expect("open live pending review");
    (review, BrowserProof::read(response.body(), stamp))
}

pub(super) fn form(body: impl Into<Vec<u8>>) -> Request<Vec<u8>> {
    Request::builder()
        .method(Method::POST)
        .uri("/send-review")
        .header(HOST, TRUSTED_HOST)
        .header(ORIGIN, TRUSTED_ORIGIN)
        .header(CONTENT_TYPE, FORM_TYPE)
        .body(body.into())
        .unwrap()
}

pub(super) struct BrowserProof {
    pub(super) value: String,
    stamp: ReviewStamp,
}

impl BrowserProof {
    pub(super) fn read(html: &str, stamp: ReviewStamp) -> Self {
        let proof = Self {
            value: proof(html).to_owned(),
            stamp,
        };
        let form = tags(html, "form").next().expect("review form");
        assert_eq!(
            attribute(form, "data-credential-id"),
            Some(URL_SAFE_NO_PAD.encode(chat::PASSKEY.credential_id).as_str())
        );
        for decision in ["send", "decline"] {
            let mut buttons = tags(html, "button").filter(|button| {
                attribute(button, "name") == Some("decision")
                    && attribute(button, "value") == Some(decision)
            });
            let button = buttons.next().expect("one button for each decision");
            assert!(buttons.next().is_none());
            assert_eq!(
                attribute(button, "data-challenge"),
                proof.client_data(decision, TRUSTED_ORIGIN)["challenge"].as_str()
            );
        }
        assert!(
            !html.contains(proof.stamp.as_str()),
            "review stamp stays private"
        );
        proof
    }

    fn client_data(&self, decision: &str, origin: &str) -> Value {
        let bytes = format!(
            "ponsonby/browser-send/v1\n{decision}\n{}\n{}",
            self.value,
            self.stamp.as_str()
        );
        json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(digest(&SHA256, bytes.as_bytes())),
            "origin": origin,
            "crossOrigin": false,
        })
    }

    fn sign(&self, decision: &str, origin: &str, rp_id: &str) -> Value {
        chat::sign_assertion(
            browser_key(),
            decision,
            &self.value,
            &serde_json::to_vec(&self.client_data(decision, origin)).unwrap(),
            &chat::authenticator_data(rp_id, 0x05, 0),
        )
    }

    pub(super) fn body(&self, fields: &str, assertion: &Value) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(assertion).unwrap());
        format!("proof={}&{fields}&assertion={encoded}", self.value)
    }

    pub(super) fn confirmed(&self) -> Request<Vec<u8>> {
        form(self.body(
            "decision=send&confirm=yes",
            &self.sign("send", TRUSTED_ORIGIN, TRUSTED_HOST),
        ))
    }

    pub(super) fn decline(&self) -> Request<Vec<u8>> {
        form(self.body(
            "decision=decline",
            &self.sign("decline", TRUSTED_ORIGIN, TRUSTED_HOST),
        ))
    }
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

pub(super) fn proof(html: &str) -> &str {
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
    let script_hash = format!(
        "'sha256-{}'",
        STANDARD.encode(digest(&SHA256, review_script(response.body()).as_bytes()))
    );
    assert_eq!(source_list("script-src"), Some(vec![script_hash.as_str()]));
    let style_sources = source_list("style-src").expect("style hash restricts inline CSS");
    assert_eq!(style_sources.len(), 1);
    assert!(style_sources[0].starts_with("'sha256-") && style_sources[0].ends_with('\''));
    for directive in ["img-src", "connect-src", "frame-src", "object-src"] {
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

fn review_script(html: &str) -> &str {
    let (_, script_tag) = html.split_once("<script").expect("review has a script");
    let (_, script_body) = script_tag.split_once('>').unwrap();
    let (script, rest) = script_body.split_once("</script>").unwrap();
    assert!(
        !rest.contains("<script"),
        "only the static review script is admitted"
    );
    script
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
    let first = BrowserProof::read(html, snapshot.review(&ledger, &id));
    let (_, second) = SendReview::open(&ledger, &id, login(NOW), || Some(snapshot.fresh(&saved)))
        .expect("draw another preview");
    assert_ne!(first.value, proof(second.body()));
    assert_eq!(review_script(html), review_script(second.body()));
    for private in [
        first.value.as_str(),
        SENDER,
        CC,
        BCC[0],
        "Invoice",
        "first line",
    ] {
        assert!(
            !review_script(html).contains(private),
            "script contains reviewed data"
        );
    }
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
    assert!(!html.contains("<script>alert(41)</script>"));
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
    let decisions: Vec<_> = tags(html, "button")
        .filter(|button| attribute(button, "name") == Some("decision"))
        .collect();
    assert_eq!(decisions.len(), 2);
    for button in decisions {
        assert!(
            button
                .split_ascii_whitespace()
                .any(|word| { word == "disabled" || word.starts_with("disabled=") }),
            "decision starts disabled until the browser can verify it"
        );
    }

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
            origin: "http://review.example.test",
            ..login(NOW)
        },
        ReviewLogin {
            origin: "https://user@review.example.test",
            ..login(NOW)
        },
        ReviewLogin {
            origin: "https://review.example.test/path",
            ..login(NOW)
        },
    ] {
        let saved = snapshot.saved();
        assert!(
            SendReview::open(&ledger, &id, broken, || Some(snapshot.fresh(&saved))).is_err(),
            "invalid browser binding must not render a review"
        );
    }
    for broken in [
        ReviewLogin {
            paired_key: &[],
            ..login(NOW)
        },
        ReviewLogin {
            paired_key: &[0; 65],
            ..login(NOW)
        },
        ReviewLogin {
            passkey: Passkey {
                credential_id: &[],
                ..chat::PASSKEY
            },
            ..login(NOW)
        },
        ReviewLogin {
            passkey: Passkey {
                user_handle: &[],
                ..chat::PASSKEY
            },
            ..login(NOW)
        },
        ReviewLogin {
            passkey: Passkey {
                origin: FOREIGN_ORIGIN,
                ..chat::PASSKEY
            },
            ..login(NOW)
        },
        ReviewLogin {
            passkey: Passkey {
                top_origin: Some(FOREIGN_ORIGIN),
                ..chat::PASSKEY
            },
            ..login(NOW)
        },
    ] {
        assert!(
            SendReview::open(&ledger, &id, broken, || {
                panic!("unsupported pairing read a draft before refusal")
            })
            .is_err()
        );
    }
    for origin in [
        "https://192.0.2.15",
        "https://192.0.2.15:8443",
        "https://[2001:db8::15]",
        "https://[2001:db8::15]:8443",
        "https://review.example.test:443",
    ] {
        let broken = ReviewLogin {
            origin,
            passkey: Passkey {
                origin,
                ..chat::PASSKEY
            },
            ..login(NOW)
        };
        assert!(
            SendReview::open(&ledger, &id, broken, || {
                panic!("invalid matching HTTPS origins read a draft before refusal")
            })
            .is_err(),
            "{origin}"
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
        let mut request = proof.confirmed();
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

    let invalid_forms: [fn(&BrowserProof, &str) -> Vec<u8>; 17] = [
        |_, valid| valid.replace("&confirm=yes", "").into_bytes(),
        |_, valid| valid.replace("confirm=yes", "confirm=no").into_bytes(),
        |_, valid| format!("{valid}&confirm=yes").into_bytes(),
        |_, valid| format!("{valid}&decision=decline").into_bytes(),
        |proof, valid| format!("{valid}&proof={}", proof.value).into_bytes(),
        |_, valid| format!("{valid}&unrecognized=value").into_bytes(),
        |_, valid| {
            valid
                .replace("decision=send", "decision=%73end")
                .into_bytes()
        },
        |_, valid| format!("{valid}&").into_bytes(),
        |_, valid| valid.replace("confirm=yes", "confirm=yes+").into_bytes(),
        |proof, _| {
            proof
                .body(
                    "decision=decline&confirm=no",
                    &proof.sign("decline", TRUSTED_ORIGIN, TRUSTED_HOST),
                )
                .into_bytes()
        },
        |_, valid| valid.replace("confirm=yes", "confirm=\0yes").into_bytes(),
        |_, valid| {
            let mut bytes = valid.as_bytes().to_vec();
            bytes.push(0xff);
            bytes
        },
        |_, valid| {
            let (_, duplicate) = valid.split_once("&assertion=").unwrap();
            format!("{valid}&assertion={duplicate}").into_bytes()
        },
        |_, valid| format!("{valid}=").into_bytes(),
        |proof, _| {
            let mut assertion = proof.sign("send", TRUSTED_ORIGIN, TRUSTED_HOST);
            assertion["extra"] = json!(true);
            proof
                .body("decision=send&confirm=yes", &assertion)
                .into_bytes()
        },
        |_, valid| {
            let (prefix, encoded) = valid.split_once("&assertion=").unwrap();
            let mut bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
            bytes.resize(8193, b' ');
            format!("{prefix}&assertion={}", URL_SAFE_NO_PAD.encode(bytes)).into_bytes()
        },
        |_, valid| {
            let (prefix, encoded) = valid.split_once("&assertion=").unwrap();
            let assertion = URL_SAFE_NO_PAD.decode(encoded).unwrap();
            let json = std::str::from_utf8(&assertion).unwrap();
            let duplicate = format!(r#"{{"decision":"send",{}"#, &json[1..]);
            format!("{prefix}&assertion={}", URL_SAFE_NO_PAD.encode(duplicate)).into_bytes()
        },
    ];
    for (index, alter_form) in invalid_forms.into_iter().enumerate() {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let send = proof.sign("send", TRUSTED_ORIGIN, TRUSTED_HOST);
        let valid = proof.body("decision=send&confirm=yes", &send);
        assert!(
            valid.len() > 256,
            "valid assertions exceed the obsolete form limit"
        );
        let invalid_body = alter_form(&proof, &valid);
        assert!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &form(invalid_body),
                    || panic!("invalid form read draft"),
                    transport,
                )
                .await
                .is_err(),
            "accepted malformed form {index}"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn browser_form_accepts_8192_wire_bytes_and_refuses_8193() {
    const FORM_BYTE_LIMIT: usize = 8192;

    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-form-limit", "Check the encoded form size");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));

    let decline_form = |proof: &BrowserProof, wire_bytes: usize| {
        let assertion = proof.sign("decline", TRUSTED_ORIGIN, TRUSTED_HOST);
        let prefix = format!("proof={}&decision=decline&assertion=", proof.value);
        let encoded_bytes = wire_bytes - prefix.len();
        let decoded_bytes = encoded_bytes * 3 / 4;
        let mut json = serde_json::to_vec(&assertion).unwrap();
        assert!(json.len() < decoded_bytes && decoded_bytes < FORM_BYTE_LIMIT);
        // JSON permits trailing whitespace. It preserves the assertion fields and signed bytes.
        json.resize(decoded_bytes, b' ');
        let body = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(json));
        assert_eq!(body.len(), wire_bytes);
        form(body)
    };

    let (over_limit, proof) = open(&ledger, &id, &snapshot);
    assert!(
        over_limit
            .decide(
                &mut ledger,
                login(NOW),
                &decline_form(&proof, FORM_BYTE_LIMIT + 1),
                || panic!("over-limit form performed a live read"),
                transport,
            )
            .await
            .is_err()
    );
    assert_state(&ledger, &id, ApprovalState::Pending);
    assert_no_connection(&listener);

    let (at_limit, proof) = open(&ledger, &id, &snapshot);
    assert_eq!(
        at_limit
            .decide(
                &mut ledger,
                login(NOW),
                &decline_form(&proof, FORM_BYTE_LIMIT),
                || Some(snapshot.fresh(&saved)),
                transport,
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_state(&ledger, &id, ApprovalState::Declined);
    assert_no_connection(&listener);
}

#[tokio::test]
async fn unsigned_browser_automation_cannot_send_or_decline() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-automation", "The live page is not authority");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));

    for fields in [
        "decision=send&confirm=yes",
        "decision=decline",
        "decision=decline&confirm=yes",
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let legacy = format!("proof={}&{fields}", proof.value);
        assert!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &form(legacy),
                    || panic!("unsigned automation read a draft"),
                    transport,
                )
                .await
                .is_err(),
            "accepted {fields} with the full page and no assertion"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
    let (review, proof) = open(&ledger, &id, &snapshot);
    assert_eq!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &proof.decline(),
                || Some(snapshot.fresh(&saved)),
                transport,
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn signed_browser_assertions_require_the_exact_review_decision_and_webauthn_binding() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-webauthn", "Verify this preview");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let (_, other) = open(&ledger, &id, &snapshot);
    let other_draft = Snapshot::new("browser-other-version", "Unreviewed draft version");
    let other_id = other_draft.request(&mut ledger).unwrap();
    let unpaired_key = chat::holder_key();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));

    for case in [
        "wrong signed origin",
        "cross-origin frame",
        "top origin on a top-level assertion",
        "unsupported challenge version",
        "wrong relying-party domain",
        "unverified user",
        "no presence",
        "nonzero counter",
        "different backup eligibility",
        "wrong outer nonce only",
        "valid signature from another preview",
        "challenge binds another review stamp",
        "wrong signed decision",
        "wrong credential ID",
        "wrong user handle",
        "unpaired signing key",
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let mut client = proof.client_data("send", TRUSTED_ORIGIN);
        let mut signer = browser_key();
        let mut rp_id = TRUSTED_HOST;
        let mut flags = 0x05;
        let mut counter = 0;
        match case {
            "wrong signed origin" => client["origin"] = json!(FOREIGN_ORIGIN),
            "cross-origin frame" => client["crossOrigin"] = json!(true),
            "top origin on a top-level assertion" => client["topOrigin"] = json!(TRUSTED_ORIGIN),
            "unsupported challenge version" => {
                let v2 = format!(
                    "ponsonby/browser-send/v2\nsend\n{}\n{}",
                    proof.value,
                    proof.stamp.as_str()
                );
                client["challenge"] = json!(URL_SAFE_NO_PAD.encode(digest(&SHA256, v2.as_bytes())));
            }
            "wrong relying-party domain" => rp_id = "example.test",
            "unverified user" => flags = 0x01,
            "no presence" => flags = 0x04,
            "nonzero counter" => counter = 1,
            "different backup eligibility" => flags = 0x0d,
            "valid signature from another preview" => {
                client = other.client_data("send", TRUSTED_ORIGIN)
            }
            "challenge binds another review stamp" => {
                let other_stamp = BrowserProof {
                    value: proof.value.clone(),
                    stamp: other_draft.review(&ledger, &other_id),
                };
                client = other_stamp.client_data("send", TRUSTED_ORIGIN);
            }
            "wrong signed decision" => client = proof.client_data("decline", TRUSTED_ORIGIN),
            "unpaired signing key" => signer = &unpaired_key,
            "wrong outer nonce only" | "wrong credential ID" | "wrong user handle" => {}
            _ => unreachable!("unknown assertion case"),
        }
        let mut assertion = chat::sign_assertion(
            signer,
            "send",
            &proof.value,
            &serde_json::to_vec(&client).unwrap(),
            &chat::authenticator_data(rp_id, flags, counter),
        );
        match case {
            "wrong outer nonce only" => assertion["nonce"] = json!(other.value),
            "wrong credential ID" => {
                assertion["credentialId"] = json!(URL_SAFE_NO_PAD.encode(b"other-credential"))
            }
            "wrong user handle" => {
                assertion["userHandle"] = json!(URL_SAFE_NO_PAD.encode(b"other-handle"))
            }
            _ => {}
        }
        let request = form(proof.body("decision=send&confirm=yes", &assertion));
        assert!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &request,
                    || panic!("invalid holder assertion read the draft: {case}"),
                    transport,
                )
                .await
                .is_err(),
            "accepted {case}"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
    let (review, proof) = open(&ledger, &id, &snapshot);
    assert_eq!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &proof.decline(),
                || Some(snapshot.fresh(&saved)),
                transport,
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn replacing_the_browser_pairing_requires_a_new_preview() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new(
        "browser-new-pairing",
        "Review with the pairing used to open",
    );
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let replaced_key = chat::holder_key();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    for case in [
        "old signature after replacement",
        "replacement key",
        "replacement credential",
        "replacement user handle",
        "change of backup eligibility",
        "change to a frame",
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let mut changed = login(NOW);
        let mut signer = browser_key();
        let mut flags = 0x05;
        match case {
            "old signature after replacement" => {
                changed.paired_key = replaced_key.public_key().as_ref()
            }
            "replacement key" => {
                changed.paired_key = replaced_key.public_key().as_ref();
                signer = &replaced_key;
            }
            "replacement credential" => changed.passkey.credential_id = b"replacement-credential",
            "replacement user handle" => changed.passkey.user_handle = b"replacement-handle",
            "change of backup eligibility" => {
                changed.passkey.backup_eligible = true;
                flags |= 0x08;
            }
            "change to a frame" => changed.passkey.top_origin = Some(FOREIGN_ORIGIN),
            _ => unreachable!("unknown replacement case"),
        }
        let client = serde_json::to_vec(&proof.client_data("decline", TRUSTED_ORIGIN)).unwrap();
        let mut assertion = chat::sign_assertion(
            signer,
            "decline",
            &proof.value,
            &client,
            &chat::authenticator_data(TRUSTED_HOST, flags, 0),
        );
        assertion["credentialId"] = json!(URL_SAFE_NO_PAD.encode(changed.passkey.credential_id));
        assertion["userHandle"] = json!(URL_SAFE_NO_PAD.encode(changed.passkey.user_handle));
        let request = form(proof.body("decision=decline", &assertion));
        assert!(
            review
                .decide(
                    &mut ledger,
                    changed,
                    &request,
                    || panic!("changed pairing read a draft: {case}"),
                    transport,
                )
                .await
                .is_err(),
            "accepted {case}"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
    let (review, proof) = open(&ledger, &id, &snapshot);
    assert_eq!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &proof.decline(),
                || Some(snapshot.fresh(&saved)),
                transport,
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_no_connection(&listener);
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
    assert_ne!(first_proof.value, other_proof.value);
    assert!(
        first
            .decide(
                &mut ledger,
                login(NOW),
                &other_proof.confirmed(),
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
            passkey: Passkey {
                origin: FOREIGN_ORIGIN,
                ..chat::PASSKEY
            },
            ..login(NOW)
        },
        login(NOW - 1),
        login(NOW + 300),
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let request = if changed.origin == FOREIGN_ORIGIN {
            let signed = proof.sign("send", FOREIGN_ORIGIN, "foreign.example.invalid");
            let mut request = form(proof.body("decision=send&confirm=yes", &signed));
            request
                .headers_mut()
                .insert(HOST, "foreign.example.invalid".parse().unwrap());
            request
                .headers_mut()
                .insert(ORIGIN, FOREIGN_ORIGIN.parse().unwrap());
            request
        } else {
            proof.confirmed()
        };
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
async fn signed_decline_rechecks_the_draft_and_closes_every_open_view_without_smtp() {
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
        let saved = snapshot.saved();
        let signed = proof.sign("decline", TRUSTED_ORIGIN, TRUSTED_HOST);
        assert_eq!(
            first
                .decide(
                    &mut ledger,
                    login(NOW + 1),
                    &form(proof.body(fields, &signed)),
                    || {
                        let mut fresh = snapshot.fresh(&saved);
                        fresh.now = NOW + 1;
                        Some(fresh)
                    },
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
                    &second_proof.confirmed(),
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
async fn signed_decline_refuses_missing_or_changed_live_evidence_without_consuming_the_request() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-decline-live", "Decline this saved version");
    let saved = snapshot.saved();
    let edited = Snapshot::new("browser-decline-live", "A changed subject");
    let edited_saved = edited.saved();
    assert_eq!(snapshot.reference.request_id, edited.reference.request_id);
    assert_ne!(snapshot.reference.revision, edited.reference.revision);
    let mut other_mailbox =
        Snapshot::new("browser-decline-live", "Decline this saved version").scope;
    other_mailbox.mailbox_id = "different-fictional-mailbox".to_owned();
    let mut changed_scope = snapshot.fresh(&saved);
    changed_scope.scope = &other_mailbox;
    let mut changed_grant = snapshot.fresh(&saved);
    changed_grant.grant_revision =
        "ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0ab1479d0";
    let mut changed_session = snapshot.fresh(&saved);
    changed_session.session_id = "different-fictional-session";
    let id = snapshot.request(&mut ledger).unwrap();
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let transport = Some((&destination, &credential));
    for (case, fresh) in [
        ("missing live evidence", None),
        ("changed draft version", Some(edited.fresh(&edited_saved))),
        ("changed mailbox", Some(changed_scope)),
        ("changed grant", Some(changed_grant)),
        ("changed session", Some(changed_session)),
    ] {
        let (review, proof) = open(&ledger, &id, &snapshot);
        let checked = Cell::new(false);
        assert_eq!(
            review
                .decide(
                    &mut ledger,
                    login(NOW),
                    &proof.decline(),
                    || {
                        checked.set(true);
                        fresh
                    },
                    transport,
                )
                .await,
            Err(ApprovalError::Changed),
            "{case}"
        );
        assert!(
            checked.get(),
            "decline skipped the live comparison for {case}"
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
        assert_no_connection(&listener);
    }
    let (review, proof) = open(&ledger, &id, &snapshot);
    assert_eq!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &proof.decline(),
                || Some(snapshot.fresh(&saved)),
                transport,
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_no_connection(&listener);
    drop(ledger);
    assert_state(&database.reopen(), &id, ApprovalState::Declined);
}

#[tokio::test]
async fn a_new_preview_does_not_extend_the_original_request_deadline() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-original-deadline", "Keep the original deadline");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let (_, original) = open(&ledger, &id, &snapshot);
    let (reopened, newer) = open_as(&ledger, &id, &snapshot, login(EXPIRES - 1));
    assert_ne!(original.value, newer.value);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    assert!(
        reopened
            .decide(
                &mut ledger,
                login(EXPIRES),
                &newer.confirmed(),
                || {
                    let mut live = snapshot.fresh(&saved);
                    live.now = EXPIRES;
                    Some(live)
                },
                Some((&destination, &credential)),
            )
            .await
            .is_err()
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn withdrawn_browser_approval_cannot_be_signed_into_a_send() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("browser-withdrawn", "This approval was withdrawn");
    let id = snapshot.request(&mut ledger).unwrap();
    let (review, proof) = open(&ledger, &id, &snapshot);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    ledger
        .cancel(&id, HOLDER, NOW, Cancellation::Withdraw)
        .unwrap();
    assert_eq!(
        review
            .decide(
                &mut ledger,
                login(NOW),
                &proof.confirmed(),
                || panic!("withdrawn approval cannot read the draft"),
                Some((&destination, &credential)),
            )
            .await,
        Err(ApprovalError::Closed)
    );
    assert_state(&ledger, &id, ApprovalState::Withdrawn);
    assert_no_connection(&listener);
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
                &proof.confirmed(),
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
            review.decide(&mut ledger, login(NOW), &proof.confirmed(), || {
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
        peer::Step::CloseWithin(Duration::from_secs(2)),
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
                &proof.confirmed(),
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
                &second_proof.confirmed(),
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
                peer::Step::CloseWithin(Duration::from_secs(2)),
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
                    &proof.confirmed(),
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
async fn interrupted_signed_browser_submission_remains_consumed_after_reopen() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new(
        "browser-abandoned-submission",
        "No second send after lost receipt",
    );
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let (review, proof) = open(&ledger, &id, &snapshot);
    let (replay, replay_proof) = open(&ledger, &id, &snapshot);
    let (received_data, wait_for_data) = oneshot::channel();
    let mut steps = through_data(&snapshot, MAIL_FROM_ACCEPTED);
    steps.extend([
        peer::Step::Signal(received_data),
        peer::Step::CloseWithin(Duration::from_secs(2)),
    ]);
    let (port, recipient_peer) = peer::start(steps).await;
    let destination = endpoint(port, SMTP_BUDGET);
    let credential = SmtpCredential::new(SENDER, SECRET).unwrap();
    let request = proof.confirmed();
    {
        let submission = review.decide(
            &mut ledger,
            login(NOW),
            &request,
            || Some(snapshot.fresh(&saved)),
            Some((&destination, &credential)),
        );
        tokio::select! {
            result = submission => panic!("browser settled before SMTP receipt: {result:?}"),
            reached = timeout(WATCHDOG, wait_for_data) => {
                reached.expect("SMTP peer received the exact DATA").expect("peer notified test");
            }
        }
    }
    peer::finish(recipient_peer).await;
    drop(ledger);
    let mut ledger = database.reopen();
    assert_state(&ledger, &id, ApprovalState::OutcomeUnknown);
    let listener = idle_listener();
    let destination = endpoint(listener.local_addr().unwrap().port(), SMTP_BUDGET);
    assert_eq!(
        replay
            .decide(
                &mut ledger,
                login(NOW),
                &replay_proof.confirmed(),
                || panic!("consumed approval cannot read a draft on replay"),
                Some((&destination, &credential)),
            )
            .await,
        Err(ApprovalError::Closed)
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn canonical_dns_with_explicit_nondefault_port_requires_exact_host_and_origin() {
    let database = TemporaryDirectory::new();
    let mut ledger = database.ledger();
    let snapshot = Snapshot::new("dns-origin-port", "Review through a DNS origin");
    let saved = snapshot.saved();
    let id = snapshot.request(&mut ledger).unwrap();
    let origin = "https://review.example.test:8443";
    let host = "review.example.test:8443";
    let port_login = || ReviewLogin {
        origin,
        passkey: Passkey {
            origin,
            ..chat::PASSKEY
        },
        ..login(NOW)
    };
    for (submitted_host, submitted_origin) in [(TRUSTED_HOST, origin), (host, TRUSTED_ORIGIN)] {
        let (review, proof) = open_as(&ledger, &id, &snapshot, port_login());
        let signed = proof.sign("decline", origin, TRUSTED_HOST);
        let mut request = form(proof.body("decision=decline", &signed));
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
                    port_login(),
                    &request,
                    || panic!("invalid request may not read the draft"),
                    None
                )
                .await
                .is_err()
        );
        assert_state(&ledger, &id, ApprovalState::Pending);
    }
    let (review, proof) = open_as(&ledger, &id, &snapshot, port_login());
    let signed = proof.sign("decline", origin, TRUSTED_HOST);
    let mut request = form(proof.body("decision=decline", &signed));
    request.headers_mut().insert(HOST, host.parse().unwrap());
    request
        .headers_mut()
        .insert(ORIGIN, origin.parse().unwrap());
    assert_eq!(
        review
            .decide(
                &mut ledger,
                port_login(),
                &request,
                || Some(snapshot.fresh(&saved)),
                None
            )
            .await,
        Ok(ReviewOutcome::Declined)
    );
    assert_state(&ledger, &id, ApprovalState::Declined);
}
