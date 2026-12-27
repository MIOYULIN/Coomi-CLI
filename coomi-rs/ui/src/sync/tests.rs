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
}

tokio::task_local! {
    static RELAY: RefCell<Relay>;
}

// Keep the real request serialization and response parsing, without a TCP listener.
pub(super) fn relay_response(request: reqwest::Request) -> Response {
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
                relay
                    .messages
                    .push(json!({"message_id":42,"envelope":body["envelope"]}));
                json!({})
            }
            ("GET", "/v1/messages") => {
                assert_eq!(request.url().query(), Some("since=0"));
                json!({"messages":relay.messages})
            }
            ("POST", "/v1/messages/42/ack") => {
                assert_eq!(relay.messages.len(), 1);
                relay.messages.clear();
                json!({})
            }
            _ => panic!("unexpected request"),
        }
    });
    http::Response::new(response.to_string()).into()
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
            assert_eq!(
                dest.snapshot_json(session_id).expect("received"),
                source.snapshot_json(session_id).expect("sent")
            );
            RELAY.with(|r| r.borrow_mut().fail_ack = false);
            let replay = Pull.run(b.path(), None).await.expect("retry");
            assert!(replay.contains("已跳过 1"));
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
