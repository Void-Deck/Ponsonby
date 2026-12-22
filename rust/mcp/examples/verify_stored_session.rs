// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

#[cfg(unix)]
mod unix {
    use std::cell::{Cell, RefCell};
    use std::io::{self, BufRead, Write};
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    use ponsonby_mcp::RequestBody;
    use ponsonby_mcp::authorization::{Issuer, RevocationReply, RevocationRequest};
    use ponsonby_mcp::discovery::DiscoveryReply;
    use ponsonby_mcp::grant_snapshot::GrantStore;
    use ponsonby_mcp::inbox_reference::InboxScope;
    use ponsonby_mcp::mail_read::{
        InboxSection, MessageKey, MessageUnavailable, SectionResponse, Selection,
    };
    use ponsonby_mcp::message_body::MessageBody;
    use ponsonby_mcp::plain_text::{Charset, PlainText, TransferEncoding};
    use ponsonby_mcp::session_ledger::SessionLedger;
    use ponsonby_mcp::session_ledger::calendar_consent::HolderBinding;
    use ponsonby_mcp::session_reader::{InboxProvider, SessionStore};
    use ponsonby_mcp::stored_session::{StoredInbox, StoredSession, VerifiedAccess};
    use serde::Deserialize;
    use serde_json::{Value, json};

    const BODY: &str = "Fictional stored-session body marker";
    const PROTOCOL: &str = "2025-11-25";

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fixture {
        grant_dir: PathBuf,
        anchor_dir: PathBuf,
        session_dir: PathBuf,
        uid: u32,
        binding: String,
        mailbox: String,
        owner_id: String,
        connection_id: String,
        mailbox_id: String,
        access_id: String,
        starts: i64,
        expires: i64,
        now: Option<i64>,
        grant_key: [u8; 32],
        mail_key: [u8; 32],
        reference_key: [u8; 32],
        reference: String,
        pause_provider: bool,
        pause_delivery: bool,
        authority: Option<Authority>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Authority {
        issuer: String,
        subject: String,
        resource: String,
        client_id: String,
        public_key_pem: String,
        authorization: Vec<String>,
        command: Command,
    }

    #[derive(Deserialize)]
    #[serde(
        tag = "kind",
        rename_all = "camelCase",
        rename_all_fields = "camelCase"
    )]
    enum Command {
        Bearer,
        CalendarConsent {
            holder: String,
            connection: String,
            mailbox: String,
            policy_revision: String,
            client_id: String,
            resource: String,
            redirect_uri: String,
        },
        Revoke {
            content_type: String,
            body: Vec<u8>,
            secret_sha256: [u8; 32],
            pause_before_revocation: bool,
        },
    }

    struct Schedule {
        input: RefCell<io::StdinLock<'static>>,
        time: Cell<Option<i64>>,
    }

    #[derive(Deserialize)]
    struct Resume {
        now: Option<i64>,
    }

    impl Schedule {
        fn wait(&self, event: &'static str) -> Result<(), MessageUnavailable> {
            emit(json!({ "event": event }));
            let control: Resume =
                read_input(&mut *self.input.borrow_mut()).ok_or(MessageUnavailable)?;
            self.time.set(control.now);
            Ok(())
        }
    }

    struct Provider<'a> {
        schedule: &'a Schedule,
        pause: bool,
        opens: Cell<usize>,
        peeks: Cell<usize>,
    }

    struct Section<'a> {
        schedule: &'a Schedule,
        pause: bool,
        peeks: &'a Cell<usize>,
        key: MessageKey,
    }

    impl<'a> InboxProvider for &'a Provider<'a> {
        type Section = Section<'a>;

        fn open_body(
            &self,
            key: MessageKey,
        ) -> Result<(Self::Section, MessageBody), MessageUnavailable> {
            self.opens.set(self.opens.get() + 1);
            if key.uid_validity.get() != 37 || key.uid.get() != 19 {
                return Err(MessageUnavailable);
            }
            if self.pause {
                self.schedule.wait("open")?;
            }
            let section = Section {
                schedule: self.schedule,
                pause: self.pause,
                peeks: &self.peeks,
                key,
            };
            let body = MessageBody::Plain(PlainText {
                charset: Charset::Utf8,
                encoding: TransferEncoding::SevenBit,
            });
            Ok((section, body))
        }
    }

    impl InboxSection for Section<'_> {
        fn selection(&self) -> Option<Selection> {
            Some(Selection {
                uid_validity: self.key.uid_validity,
                read_only: true,
            })
        }

        fn peek(&mut self, uid: NonZeroU32, max_bytes: usize) -> Option<SectionResponse> {
            self.peeks.set(self.peeks.get() + 1);
            if uid != self.key.uid || max_bytes < BODY.len() {
                return None;
            }
            let body = SectionResponse {
                key: self.key,
                bytes: BODY.as_bytes().to_vec(),
            };
            if self.pause {
                self.schedule.wait("peek").ok()?;
            }
            Some(body)
        }
    }

    fn emit(event: Value) {
        let mut output = io::stdout().lock();
        writeln!(output, "{event}").expect("Write fixture event");
        output.flush().expect("Flush fixture event");
    }

    fn read_input<T: serde::de::DeserializeOwned>(input: &mut impl BufRead) -> Option<T> {
        let mut line = String::new();
        input.read_line(&mut line).ok()?;
        serde_json::from_str(&line).ok()
    }

    fn request(message: Value) -> RequestBody {
        RequestBody::default()
            .append(message.to_string().as_bytes())
            .expect("Fictional request fits the body limit")
    }

    fn tool_list_request(id: u32) -> RequestBody {
        request(json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" }))
    }

    fn discovery(reply: DiscoveryReply) -> Value {
        match reply {
            DiscoveryReply::Json(bytes) => {
                serde_json::from_slice(&bytes).expect("Discovery reply is JSON")
            }
            DiscoveryReply::Accepted => json!("accepted"),
            DiscoveryReply::Unauthorized => json!("unauthorized"),
        }
    }

    fn projection(session: &StoredSession<'_>, session_id: &str) -> Value {
        let mut callbacks = 0;
        let permissions = session.with_current(session_id, |grant| {
            callbacks += 1;
            grant.map(|current| {
                json!({
                    "body": current.permissions.can_open_body(),
                    "list": current.permissions.can_list(),
                    "readState": current.permissions.can_change_read_state(),
                    "masks": current.permissions.masks(),
                    "matchesSession": current.identity.session_id == session_id,
                })
            })
        });
        json!({ "callbacks": callbacks, "permissions": permissions })
    }

    pub fn run() -> Option<()> {
        let mut input = io::stdin().lock();
        let fixture: Fixture = read_input(&mut input)?;
        let schedule = Schedule {
            input: RefCell::new(input),
            time: Cell::new(fixture.now),
        };

        let Ok(grants) = GrantStore::open(
            &fixture.grant_dir,
            &fixture.anchor_dir,
            fixture.uid,
            &fixture.grant_key,
            &fixture.binding,
        ) else {
            emit(json!({ "event": "store-unavailable" }));
            return Some(());
        };
        let Ok(sessions) = SessionLedger::open(
            &fixture.session_dir,
            fixture.uid,
            &fixture.binding,
            &fixture.mailbox,
        ) else {
            emit(json!({ "event": "store-unavailable" }));
            return Some(());
        };
        let inbox = || StoredInbox {
            grants: &grants,
            sessions: &sessions,
            scope: InboxScope {
                owner_id: &fixture.owner_id,
                connection_id: &fixture.connection_id,
                mailbox_id: &fixture.mailbox_id,
            },
            reference_key: &fixture.reference_key,
            mail_key: &fixture.mail_key,
        };
        let now = || schedule.time.get();
        let verified = if let Some(authority) = &fixture.authority {
            let issuer = Issuer {
                issuer: &authority.issuer,
                subject: &authority.subject,
                resource: &authority.resource,
                client_id: &authority.client_id,
                public_key_pem: authority.public_key_pem.as_bytes(),
            };
            let authorization: Vec<&str> =
                authority.authorization.iter().map(String::as_str).collect();
            match &authority.command {
                Command::Bearer => {
                    let Some(access) =
                        now().and_then(|seconds| issuer.verify(&authorization, seconds))
                    else {
                        emit(json!({ "event": "not-verified" }));
                        return Some(());
                    };
                    Some(access)
                }
                Command::CalendarConsent {
                    holder,
                    connection,
                    mailbox,
                    policy_revision,
                    client_id,
                    resource,
                    redirect_uri,
                } => {
                    let binding = HolderBinding {
                        holder: holder.clone(),
                        connection: connection.clone(),
                        mailbox: mailbox.clone(),
                        policy_revision: policy_revision.clone(),
                        client_id: client_id.clone(),
                        resource: resource.clone(),
                        redirect_uri: redirect_uri.clone(),
                    };
                    let Some(consent) =
                        issuer.calendar_consent(&authorization, inbox(), &now, binding)
                    else {
                        emit(json!({ "event": "calendar-consent", "bound": false }));
                        return Some(());
                    };
                    let seconds = now()?;
                    let access = issuer.verify(&authorization, seconds)?;
                    let session = access.bind(inbox(), &now)?;
                    let provider = &Provider {
                        schedule: &schedule,
                        pause: false,
                        opens: Cell::new(0),
                        peeks: Cell::new(0),
                    };
                    let reader = session.reader(&provider);
                    let session_id = reader.identity.session_id;
                    let calendar = consent.calendar_for(seconds, session_id);
                    let mut event = json!({
                        "event": "calendar-consent",
                        "bound": true,
                        "mailBlocked": consent.mail_blocked(session_id),
                        "hasCalendar": calendar.is_some(),
                    });
                    if let Some((target, permissions)) = calendar {
                        event["calendar"] = json!({
                            "enrollment": target.enrollment,
                            "collection": target.collection,
                            "combined": target.combined,
                            "permissions": {
                                "availability": permissions.availability,
                                "details": permissions.details,
                                "location": permissions.location,
                                "write": permissions.write,
                                "delete": permissions.delete,
                                "taskRead": permissions.task_read,
                                "taskWrite": permissions.task_write,
                                "taskDelete": permissions.task_delete,
                                "taskCategories": permissions.task_categories,
                            },
                        });
                    }
                    emit(event);
                    return Some(());
                }
                Command::Revoke {
                    content_type,
                    body,
                    secret_sha256,
                    pause_before_revocation,
                } => {
                    if *pause_before_revocation {
                        schedule.wait("revoke").ok()?;
                    }
                    let request = RevocationRequest {
                        authorization: &authorization,
                        content_type,
                        body,
                    };
                    let reply = issuer.revoke(request, secret_sha256, &grants, &sessions, now()?);
                    let outcome = match reply {
                        RevocationReply::Ok => "ok",
                        RevocationReply::InvalidClient => "invalid-client",
                        RevocationReply::InvalidRequest => "invalid-request",
                        RevocationReply::Unavailable => "unavailable",
                    };
                    emit(json!({ "event": "revocation", "outcome": outcome }));
                    return Some(());
                }
            }
        } else {
            None
        };
        let session = match &verified {
            Some(access) => access.bind(inbox(), &now),
            None => inbox().bind(
                VerifiedAccess {
                    access_id: &fixture.access_id,
                    starts: fixture.starts,
                    expires: fixture.expires,
                },
                &now,
            ),
        };
        let Some(session) = session else {
            emit(json!({ "event": "not-bound" }));
            return Some(());
        };

        exercise_session(&fixture, &schedule, &session);
        Some(())
    }

    fn exercise_session(fixture: &Fixture, schedule: &Schedule, session: &StoredSession<'_>) {
        let provider = &Provider {
            schedule,
            pause: fixture.pause_provider,
            opens: Cell::new(0),
            peeks: Cell::new(0),
        };
        let reader = session.reader(&provider);
        let identity = &reader.identity;
        let session_id = identity.session_id;
        let family_shape = session_id.len() == 43
            && session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        let scope_matches = identity.inbox.owner_id == fixture.owner_id
            && identity.inbox.connection_id == fixture.connection_id
            && identity.inbox.mailbox_id == fixture.mailbox_id;
        let another_family = if session_id == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        } else {
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        };
        emit(json!({
            "event": "bound",
            "identityMatches": family_shape && scope_matches,
            "current": projection(session, session_id),
            "otherFamily": projection(session, another_family),
        }));

        reader
            .discover(tool_list_request(1), Some(PROTOCOL), |reply| {
                emit(json!({ "event": "tools", "id": 1, "reply": discovery(reply) }));
            })
            .expect("Accept a valid tool list request");

        let mut replies = 0;
        let mut response = None;
        let request = request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_message", "arguments": { "reference": fixture.reference } },
        }));
        reader
            .get_message(request, Some(PROTOCOL), |bytes| {
                replies += 1;
                let decoded: Value = serde_json::from_slice(&bytes).expect("Message reply is JSON");
                if fixture.pause_delivery && decoded["result"]["content"][0]["text"] == BODY {
                    schedule
                        .wait("delivery")
                        .expect("Resume authorized delivery");
                }
                response = Some(decoded);
            })
            .expect("Accept a valid get_message request");
        emit(json!({
            "event": "message",
            "replies": replies,
            "response": response,
            "opens": provider.opens.get(),
            "peeks": provider.peeks.get(),
        }));

        reader
            .discover(tool_list_request(3), Some(PROTOCOL), |reply| {
                emit(json!({ "event": "tools", "id": 3, "reply": discovery(reply) }));
            })
            .expect("Accept a valid tool list request");
        emit(json!({ "event": "current", "current": projection(session, session_id) }));
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    if unix::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Stored INBOX session probe failed.");
    std::process::ExitCode::FAILURE
}
