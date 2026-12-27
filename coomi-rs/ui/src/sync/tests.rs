use super::*;
use std::cell::RefCell;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Default)]
struct Relay {
    devices: Vec<Value>,
    messages: Vec<Value>,
    paired: bool,
    fail_ack: bool,
    last_id: u64,
    queries: Vec<u64>,
    reject_cursor: bool,
}

tokio::task_local! {
    static RELAY: RefCell<Relay>;
}

// Keep the real request serialization and response parsing, without a TCP listener.
pub(super) fn relay_response(request: reqwest::Request) -> Response {
    let since = request.url().query().map(|q| {
        q.strip_prefix("since=")
            .expect("since")
            .parse::<u64>()
            .expect("cursor")
    });
    if let Some(since) = since {
        let rejected = RELAY.with(|r| {
            let mut relay = r.borrow_mut();
            relay.queries.push(since);
            relay.reject_cursor && since != 0
        });
        if rejected {
            return http::Response::builder()
                .status(410)
                .body("")
                .expect("expired")
                .into();
        }
    }
    if request.url().path().ends_with("/ack") && RELAY.with(|r| r.borrow().fail_ack) {
        return http::Response::builder()
            .status(503)
            .body("")
            .expect("503")
            .into();
    }
    let body: Value = request
        .body()
        .and_then(|b| b.as_bytes())
        .map(|b| serde_json::from_slice(b).expect("request JSON"))
        .unwrap_or_default();
    let response = RELAY.with(|state| {
        let mut relay = state.borrow_mut();
        let endpoint = (request.method().as_str(), request.url().path());
        if endpoint == ("POST", "/v1/devices") {
            assert!(!request.headers().contains_key("authorization"));
            assert_eq!(body["platform"], "cli");
            assert!(body.get("private_key").is_none());
            let id = Uuid::new_v4();
            relay
                .devices
                .push(json!({"id":id, "name":body["name"], "public_key":body["public_key"]}));
            return json!({"id":id, "device_token":format!("test-{id}")});
        }
        let device = relay
            .devices
            .iter()
            .find(|d| {
                let id = d["id"].as_str().expect("id");
                request.headers()["authorization"] == format!("Bearer test-{id}")
            })
            .expect("authenticated device")["id"]
            .clone();
        match endpoint {
            ("POST", "/v1/pairing-codes") => json!({"code":"001234"}),
            ("POST", "/v1/pairing-codes/001234/redeem") => {
                relay.paired = true;
                json!({})
            }
            ("GET", "/v1/devices/peers") => {
                assert!(relay.paired);
                let peers: Vec<_> = relay.devices.iter().filter(|d| d["id"] != device).collect();
                json!({"peers":peers})
            }
            ("POST", "/v1/messages") => {
                assert_eq!(body["envelope"]["from_device"], device);
                assert_eq!(body["envelope"]["to_device"], body["to_device_id"]);
                assert!(!body.to_string().contains("private message"));
                relay.last_id += 1;
                let id = relay.last_id;
                relay
                    .messages
                    .push(json!({"message_id":id,"envelope":body["envelope"]}));
                json!({})
            }
            ("GET", "/v1/messages") => {
                let since = since.expect("since");
                let queue: Vec<_> = relay
                    .messages
                    .iter()
                    .filter(|m| {
                        m["envelope"]["to_device"] == device
                            && message_cursor(m).expect("id") > since
                    })
                    .collect();
                json!({"messages":queue})
            }
            ("POST", path) if path.ends_with("/ack") => {
                let index = relay
                    .messages
                    .iter()
                    .position(|m| path == format!("/v1/messages/{}/ack", m["message_id"]))
                    .expect("queued message");
                relay.messages.remove(index);
                json!({})
            }
            _ => panic!("unexpected request"),
        }
    });
    http::Response::new(response.to_string()).into()
}

fn cursor(home: &Path) -> u64 {
    SyncClient::load(home)
        .expect("reload")
        .device()
        .expect("registered")
        .last_cursor
}

async fn paired_devices() -> (tempfile::TempDir, tempfile::TempDir, Uuid) {
    let a = tempfile::tempdir().expect("sender");
    let b = tempfile::tempdir().expect("recipient");
    for (home, name) in [(a.path(), "desktop"), (b.path(), "phone")] {
        SyncCommand::Config {
            relay: "https://relay.invalid".into(),
            name: name.into(),
        }
        .run(home, None)
        .await
        .expect("register");
    }
    SyncCommand::Redeem {
        code: "001234".into(),
    }
    .run(b.path(), None)
    .await
    .expect("redeem");
    let id = SyncClient::load(b.path())
        .expect("load")
        .device()
        .expect("phone")
        .device_id;
    (a, b, id)
}

#[tokio::test]
async fn older_snapshot_is_preserved_once_even_with_a_higher_revision() {
    RELAY
        .scope(RefCell::default(), async {
            let (a, b, device_id) = paired_devices().await;
            let mut session = coomi_engine::Session::new("provider", "old", a.path().into());
            let session_id = session.id;
            let source = SessionStore::new(a.path());
            let dest = SessionStore::new(b.path());
            source.save(&session).expect("original");
            session.model = "local".into();
            session.updated_at += chrono::Duration::seconds(10);
            dest.save(&session).expect("local edit");
            let local = dest.snapshot_json(session_id).expect("before");
            SyncCommand::Push {
                session_id,
                device_id,
            }
            .run(a.path(), None)
            .await
            .expect("push");
            RELAY.with(|r| r.borrow_mut().fail_ack = true);
            let result = SyncCommand::Pull
                .run(b.path(), None)
                .await
                .expect("conflict");
            assert!(result.contains("冲突 1"));
            assert!(result.contains("确认失败 1"));
            RELAY.with(|r| r.borrow_mut().fail_ack = false);
            let retry = SyncCommand::Pull.run(b.path(), None).await.expect("retry");
            let dir = b.path().join("sessions");
            assert_eq!(fs::read_dir(&dir).expect("sessions").count(), 2);
            let path = fs::read_dir(dir)
                .expect("sessions")
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.to_string_lossy()
                        .contains(&format!("{session_id}.conflict-"))
                })
                .expect("copy");
            assert!(result.contains(&path.display().to_string()));
            assert!(retry.contains(&path.display().to_string()));
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(path).expect("copy")).expect("json"),
                source.snapshot_json(session_id).expect("source")
            );
            assert_eq!(dest.snapshot_json(session_id).expect("after"), local);
            assert_eq!(cursor(b.path()), 1);
        })
        .await;
}

#[tokio::test]
async fn encrypted_attachment_and_active_session_share_the_queue() {
    use clap::Parser;
    RELAY
        .scope(RefCell::default(), async {
            let (a, b, device_id) = paired_devices().await;
            let session = coomi_engine::Session::new("provider", "model", a.path().into());
            let session_id = session.id;
            SessionStore::new(a.path()).save(&session).expect("save");
            SyncCommand::Push {
                session_id,
                device_id,
            }
            .run(a.path(), None)
            .await
            .expect("push");
            let path = a.path().join("private file.bin");
            let bytes = b"\x00\xffprivate message";
            fs::write(&path, bytes).expect("file");
            let cli = crate::Cli::try_parse_from([
                "coomi",
                "sync",
                "push-attachment",
                &session_id.to_string(),
                &device_id.to_string(),
                path.to_str().expect("path"),
            ])
            .expect("parse");
            let Some(crate::Command::Sync { command }) = cli.command else {
                panic!("sync")
            };
            command.run(a.path(), None).await.expect("send file");
            RELAY.with(|r| {
                let relay = r.borrow();
                let message = &relay.messages[1];
                assert_eq!(message["envelope"]["kind"], "attachment");
                assert!(!message.to_string().contains("private file.bin"));
                assert!(!message.to_string().contains(&B64.encode(bytes)));
            });
            let result = SyncCommand::Pull
                .run(b.path(), Some(session_id))
                .await
                .expect("pull");
            let received = b
                .path()
                .join("sync-attachments")
                .join(session_id.to_string())
                .join("private file.bin");
            assert!(result.contains("附件 1"));
            assert!(result.contains(&received.display().to_string()));
            assert_eq!(fs::read(received).expect("received"), bytes);
            assert_eq!(cursor(b.path()), 0);
            let retry = SyncCommand::Pull.run(b.path(), None).await.expect("retry");
            assert!(retry.contains("已导入 1"));
            assert_eq!(cursor(b.path()), 1);
            fs::File::create(path)
                .expect("oversized")
                .set_len(MAX_ATTACHMENT_BYTES as u64 + 1)
                .expect("size");
            assert_eq!(command.run(a.path(), None).await, Err(TOO_LARGE));
            RELAY.with(|r| assert!(r.borrow().messages.is_empty()));
        })
        .await;
}

#[test]
fn attachment_is_confined_to_its_session_directory() {
    let home = tempfile::tempdir().expect("home");
    let session_id = Uuid::new_v4();
    let mut attachment = Attachment {
        session_id,
        name: "../../..\\private.bin".into(),
        mime: "application/octet-stream".into(),
        data_base64: B64.encode([0, 255]),
    };
    let received = save_attachment(home.path(), attachment.clone()).expect("sanitized");
    assert_eq!(
        received,
        home.path()
            .join("sync-attachments")
            .join(session_id.to_string())
            .join("private.bin")
    );
    for name in ["..", "../", ".", "x:y", "bad\0name"] {
        attachment.name = name.into();
        assert!(save_attachment(home.path(), attachment.clone()).is_err());
    }
}

#[tokio::test]
async fn persisted_cursor_recovers_from_relay_restart_and_expiration() {
    RELAY
        .scope(RefCell::default(), async {
            let (a, b, device_id) = paired_devices().await;
            let mut session = coomi_engine::Session::new("provider", "model", a.path().into());
            let session_id = session.id;
            let source = SessionStore::new(a.path());
            source.save(&session).expect("original");
            let push = SyncCommand::Push {
                session_id,
                device_id,
            };
            RELAY.with(|r| r.borrow_mut().last_id = 41);
            push.run(a.path(), None).await.expect("push");
            SyncCommand::Pull.run(b.path(), None).await.expect("import");
            assert_eq!(cursor(b.path()), 42);
            RELAY.with(|r| r.borrow_mut().last_id = 0);
            session.model = "after restart".into();
            source.save(&session).expect("edit");
            push.run(a.path(), None).await.expect("push again");
            let result = SyncCommand::Pull
                .run(b.path(), None)
                .await
                .expect("restart");
            assert!(result.contains("已导入 1"));
            assert_eq!(cursor(b.path()), 1);
            RELAY.with(|r| r.borrow_mut().reject_cursor = true);
            push.run(a.path(), None).await.expect("identical");
            let result = SyncCommand::Pull
                .run(b.path(), None)
                .await
                .expect("expired");
            assert!(result.contains("已跳过 1"));
            assert_eq!(cursor(b.path()), 2);
            RELAY.with(|r| {
                assert_eq!(r.borrow().queries, [0, 42, 0, 1, 0]);
                assert!(r.borrow().messages.is_empty());
            });
        })
        .await;
}

#[tokio::test]
async fn encrypted_handoff_and_ack_without_network() {
    RELAY
        .scope(RefCell::default(), async {
            use SyncCommand::*;
            let a = tempfile::tempdir().expect("sender");
            let b = tempfile::tempdir().expect("recipient");
            for (home, name) in [(a.path(), "desktop"), (b.path(), "phone")] {
                let status = Config {
                    relay: "https://relay.invalid/".into(),
                    name: name.into(),
                }
                .run(home, None)
                .await
                .expect("register");
                assert!(status.contains(name));
                assert!(!status.contains("test-"));
            }
            assert!(
                Pair.run(a.path(), None)
                    .await
                    .expect("code")
                    .contains("001234")
            );
            let redeemed = Redeem {
                code: "001234".into(),
            }
            .run(b.path(), None)
            .await
            .expect("redeem");
            assert!(redeemed.contains("desktop"));
            let peers = Peers.run(a.path(), None).await.expect("peers");
            assert!(peers.contains("phone"));
            let device_id = peers
                .split_whitespace()
                .next()
                .expect("peer id")
                .parse()
                .expect("uuid");
            let mut session = coomi_engine::Session::new("provider", "model", a.path().into());
            session
                .messages
                .push(coomi_engine::ChatMessage::user("private message"));
            let session_id = session.id;
            let source = SessionStore::new(a.path());
            let dest = SessionStore::new(b.path());
            source.save(&session).expect("save session");
            let push = Push {
                session_id,
                device_id,
            };
            assert!(
                push.run(a.path(), None)
                    .await
                    .expect("push")
                    .contains("revision 1")
            );
            let pending = Pull.run(b.path(), Some(session_id)).await.expect("active");
            assert!(pending.contains("待处理 1"));
            assert!(!dest.contains(session_id));
            RELAY.with(|r| r.borrow_mut().fail_ack = true);
            let imported = Pull.run(b.path(), None).await.expect("import");
            assert!(imported.contains(&session_id.to_string()));
            assert!(imported.contains("确认失败 1"));
            assert_eq!(cursor(b.path()), 0);
            assert_eq!(
                dest.snapshot_json(session_id).expect("received"),
                source.snapshot_json(session_id).expect("sent")
            );
            RELAY.with(|r| r.borrow_mut().fail_ack = false);
            let replay = Pull.run(b.path(), None).await.expect("retry");
            assert!(replay.contains("已跳过 1"));
            assert_eq!(cursor(b.path()), 1);
            RELAY.with(|relay| assert!(relay.borrow().messages.is_empty()));
            assert!(
                push.run(a.path(), None)
                    .await
                    .expect("push again")
                    .contains("revision 2")
            );
            RELAY.with(|r| r.borrow_mut().messages[0]["envelope"]["ciphertext"] = "invalid".into());
            assert!(
                Pull.run(b.path(), None)
                    .await
                    .expect("corrupt")
                    .contains("待处理 1")
            );
            RELAY.with(|r| assert_eq!(r.borrow().messages.len(), 1));
            assert_eq!(cursor(b.path()), 1);
        })
        .await;
}

#[test]
fn persists_registration_secrets_with_private_permissions() {
    let home = tempfile::tempdir().expect("home");
    let keys = DeviceKeypair::generate();
    let mut client = SyncClient::load(home.path()).expect("load");
    client.device = Some(Device {
        relay_url: "https://relay.invalid".into(),
        device_name: "phone".into(),
        device_id: Uuid::new_v4(),
        private_key: keys.private_key_bytes(),
        token: "secret-token".into(),
        peers: vec![],
        revisions: HashMap::new(),
        last_cursor: 0,
    });
    client.save().expect("save state");
    assert!(SyncClient::load(home.path()).is_err());
    drop(client);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(home.path().join("sync.json"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let restored = SyncClient::load(home.path()).expect("restore");
    let device = restored.device().expect("registered");
    assert!(device.token == "secret-token");
    assert!(device.private_key == keys.private_key_bytes());
    let status = restored.status();
    assert!(status.contains("phone"));
    assert!(!status.contains(&device.token));
    assert!(!status.contains(&serde_json::to_string(&device.private_key).expect("serialize")));
}

#[tokio::test]
async fn rejects_invalid_inputs_and_redacts_storage_errors_offline() {
    let home = tempfile::tempdir().expect("home");
    let mut client = SyncClient::load(home.path()).expect("load");
    assert_eq!(client.status(), SETUP);
    assert_eq!(client.redeem("123/45").await, Err(CODE));
    assert_eq!(client.redeem("000123").await, Err(SETUP));
    assert!(
        client
            .configure("https://user:pass@relay.invalid", "cli")
            .await
            .is_err()
    );
    assert!(
        client
            .configure("https://relay.invalid", "   ")
            .await
            .is_err()
    );
    drop(client);
    fs::write(
        home.path().join("sync.json"),
        br#"{"token":"secret-token"}"#,
    )
    .expect("write");
    assert_eq!(
        SyncCommand::Status.run(home.path(), None).await,
        Err(STORAGE)
    );
}
