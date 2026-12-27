//! Manual device handoff. The relay only receives public keys and sealed envelopes.
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use coomi_engine::SessionStore;
use coomi_sync_protocol::{DeviceKeypair, EncryptedEnvelope, Payload, SessionSnapshot, open, seal};
use reqwest::{Client, RequestBuilder, Response, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashMap, fs, path::Path, time::Duration};
use uuid::Uuid;

type Result<T> = std::result::Result<T, &'static str>;
const STORAGE: &str = "无法读写本机流转数据";
const INVALID: &str = "中继响应不正确，请检查中继地址";
const NETWORK: &str = "无法连接中继，请检查地址和网络";
const CODE: &str = "配对码错误或已过期";
const KEY: &str = "设备公钥异常，请核对配对设备";
const SETUP: &str = "尚未配置流转，请运行 coomi sync config --relay <url> --name <设备名>";

#[derive(Debug, clap::Subcommand)]
pub enum SyncCommand {
    /// Register this device. Changing relays requires pairing again.
    Config {
        #[arg(long)]
        relay: String,
        #[arg(long)]
        name: String,
    },
    /// Show local registration and cached peer count.
    Status,
    /// Generate a pairing code for another device.
    Pair,
    /// Redeem a six-digit pairing code.
    Redeem { code: String },
    /// Refresh and list paired devices.
    Peers,
    /// Send a saved session to a paired device.
    Push { session_id: Uuid, device_id: Uuid },
    /// Import waiting session snapshots.
    Pull,
}

impl SyncCommand {
    pub async fn run(&self, home: &Path, active_session: Option<Uuid>) -> Result<String> {
        let mut client = SyncClient::load(home)?;
        match self {
            Self::Config { relay, name } => {
                client.configure(relay, name).await?;
                Ok(client.status())
            }
            Self::Status => Ok(client.status()),
            Self::Pair => client.pairing_code().await,
            Self::Redeem { code } => {
                client.redeem(code).await?;
                Ok(format!("配对成功\n{}", client.peer_list()?))
            }
            Self::Peers => {
                client.peers().await?;
                client.peer_list()
            }
            Self::Push { session_id, device_id } => {
                client.peers().await?;
                let revision = client.push(*session_id, *device_id).await?;
                Ok(format!("已推送会话 {session_id} 到 {device_id} (revision {revision})"))
            }
            Self::Pull => {
                let result = client.pull(|id| Some(id) == active_session).await?;
                let mut output = format!("已导入 {}，已跳过 {}，待处理 {}，确认失败 {}",
                    result.imported.len(), result.skipped.len(), result.pending, result.ack_failed);
                for id in result.imported {
                    output.push_str(&format!("\n已导入 {id}"));
                }
                if result.active {
                    output.push_str("\n当前会话未覆盖，请切换到其他会话后重试拉取。");
                }
                if result.pending > 0 || result.ack_failed > 0 {
                    output.push_str("\n仍有未确认的消息，请稍后重试拉取。");
                }
                Ok(output)
            }
        }
    }
}

fn display_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(64).collect()
}

#[derive(Serialize, Deserialize)]
struct Peer {
    #[serde(alias = "id")]
    device_id: Uuid,
    #[serde(alias = "device_name", alias = "display_name")]
    name: String,
    #[serde(alias = "public_key_base64", alias = "public_key_b64")]
    public_key: String,
}

#[derive(Serialize, Deserialize)]
struct Device {
    relay_url: String,
    device_name: String,
    device_id: Uuid,
    private_key: [u8; 32],
    token: String,
    peers: Vec<Peer>,
    revisions: HashMap<Uuid, u64>,
}

impl Device {
    fn keys(&self) -> Result<DeviceKeypair> {
        DeviceKeypair::from_private_bytes(&self.private_key).map_err(|_| STORAGE)
    }

    fn peer_key(&self, id: Uuid) -> Result<Vec<u8>> {
        let peer = self
            .peers
            .iter()
            .find(|p| p.device_id == id)
            .ok_or("设备未配对，请刷新设备列表")?;
        B64.decode(&peer.public_key).map_err(|_| KEY)
    }

    fn request(&self, client: &Client, method: reqwest::Method, path: &str) -> RequestBuilder {
        client
            .request(method, format!("{}/v1/{path}", self.relay_url))
            .bearer_auth(&self.token)
    }
}

#[derive(Deserialize)]
struct Registration {
    #[serde(alias = "id")]
    device_id: Uuid,
    #[serde(alias = "device_token")]
    token: String,
}

#[derive(Deserialize)]
struct Message {
    #[serde(alias = "message_id")]
    id: Value,
    envelope: EncryptedEnvelope,
}

#[derive(Default)]
struct PullResult {
    imported: Vec<Uuid>,
    skipped: Vec<Uuid>,
    pending: usize,
    active: bool,
    ack_failed: usize,
}

// Never surface reqwest errors (URLs can include pairing codes), response
// bodies, or serde errors containing values from the credentials file.
async fn send(request: RequestBuilder) -> Result<Response> {
    #[cfg(not(test))]
    let response = request.send().await.map_err(|_| NETWORK)?;
    #[cfg(test)]
    let response = tests::relay_response(request.build().map_err(|_| NETWORK)?);
    match response.status().as_u16() {
        200..=299 => Ok(response),
        401 | 403 => Err("中继认证失败，请检查设备注册状态"),
        400 | 404 | 409 | 410 | 422 if response.url().path().ends_with("/redeem") => Err(CODE),
        413 => Err("会话过大，中继无法接收"),
        429 => Err("请求过于频繁，请稍后再试"),
        500..=599 => Err(NETWORK),
        _ => Err(INVALID),
    }
}

async fn list<T: DeserializeOwned>(request: RequestBuilder, field: &str) -> Result<Vec<T>> {
    let mut body: Value = send(request).await?.json().await.map_err(|_| INVALID)?;
    let entries = if body.is_array() {
        body
    } else {
        body.get_mut(field).ok_or(INVALID)?.take()
    };
    serde_json::from_value(entries).map_err(|_| INVALID)
}

struct SyncClient<'a> {
    home: &'a Path,
    http: Client,
    device: Option<Device>,
    _guard: fs::File,
}

impl<'a> SyncClient<'a> {
    fn load(home: &'a Path) -> Result<Self> {
        // CLI and TUI processes can share one home. Lock a stable file, since
        // saving sync.json replaces its inode during revision reservation.
        let guard = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(home.join("sync.lock"))
            .map_err(|_| STORAGE)?;
        fs2::FileExt::try_lock_exclusive(&guard).map_err(|_| "流转正在进行，请稍后重试")?;
        let device = match fs::read(home.join("sync.json")) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|_| STORAGE)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(STORAGE),
        };
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| NETWORK)?;
        Ok(Self {
            home,
            http,
            device,
            _guard: guard,
        })
    }

    fn device(&self) -> Result<&Device> {
        self.device.as_ref().ok_or(SETUP)
    }

    fn save(&self) -> Result<()> {
        let device = self.device()?;
        // NamedTempFile creates the file with 0600 on Unix, before writing any secrets.
        let file = tempfile::NamedTempFile::new_in(self.home).map_err(|_| STORAGE)?;
        serde_json::to_writer(file.as_file(), device).map_err(|_| STORAGE)?;
        file.as_file().sync_all().map_err(|_| STORAGE)?;
        file.persist(self.home.join("sync.json"))
            .map_err(|_| STORAGE)?;
        #[cfg(unix)]
        fs::File::open(self.home)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| STORAGE)?;
        Ok(())
    }

    fn status(&self) -> String {
        match &self.device {
            None => SETUP.into(),
            Some(d) => format!(
                "设备：{} ({})\n中继：{}\n已配对：{}（本地缓存）",
                display_name(&d.device_name),
                d.device_id,
                d.relay_url,
                d.peers.len()
            ),
        }
    }

    fn peer_list(&self) -> Result<String> {
        let peers = &self.device()?.peers;
        if peers.is_empty() {
            return Ok("暂无配对设备，请运行 coomi sync pair".into());
        }
        Ok(peers
            .iter()
            .map(|p| format!("{}  {}", p.device_id, display_name(&p.name)))
            .collect::<Vec<_>>()
            .join("\n"))
    }

    async fn configure(&mut self, address: &str, name: &str) -> Result<()> {
        let name = name.trim();
        let url = Url::parse(address.trim()).map_err(|_| "请输入有效的中继地址")?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.has_host()
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("请输入有效的中继地址");
        }
        if name.is_empty() || name.chars().count() > 64 {
            return Err("设备名称应为 1 至 64 个字符");
        }
        let relay_url = url.as_str().trim_end_matches('/').to_string();
        if let Some(d) = &mut self.device
            && d.relay_url == relay_url
        {
            // The relay has no rename endpoint in v1.
            d.device_name = name.to_owned();
        } else {
            let keys = DeviceKeypair::generate();
            let registration: Registration = send(self.http.post(format!("{relay_url}/v1/devices"))
                .json(&json!({"device_id": Uuid::new_v4(), "name":name, "platform":"cli", "public_key": keys.public_key_base64()})))
                .await?.json().await.map_err(|_| INVALID)?;
            if registration.token.trim().is_empty() {
                return Err(INVALID);
            }
            self.device = Some(Device {
                relay_url,
                device_name: name.to_owned(),
                device_id: registration.device_id,
                token: registration.token,
                private_key: keys.private_key_bytes(),
                peers: vec![],
                revisions: self.device.take().map(|d| d.revisions).unwrap_or_default(),
            });
        }
        self.save()
    }

    async fn pairing_code(&self) -> Result<String> {
        let request = self
            .device()?
            .request(&self.http, reqwest::Method::POST, "pairing-codes");
        let body: Value = send(request.json(&json!({})))
            .await?
            .json()
            .await
            .map_err(|_| INVALID)?;
        let code = body["code"]
            .as_str()
            .filter(|s| valid_code(s))
            .ok_or(INVALID)?;
        Ok(format!("配对码：{code}"))
    }

    async fn redeem(&mut self, code: &str) -> Result<()> {
        if !valid_code(code) {
            return Err(CODE);
        }
        let request = self.device()?.request(
            &self.http,
            reqwest::Method::POST,
            &format!("pairing-codes/{code}/redeem"),
        );
        send(request.json(&json!({"device_id": self.device()?.device_id}))).await?;
        self.peers().await
    }

    async fn peers(&mut self) -> Result<()> {
        let d = self.device()?;
        let peers: Vec<Peer> = list(
            d.request(&self.http, reqwest::Method::GET, "devices/peers"),
            "peers",
        )
        .await?;
        for p in &peers {
            if p.device_id == d.device_id
                || B64.decode(&p.public_key).map_err(|_| KEY)?.len() != 32
                || d.peers
                    .iter()
                    .any(|old| old.device_id == p.device_id && old.public_key != p.public_key)
            {
                return Err(KEY);
            }
        }
        self.device.as_mut().ok_or(STORAGE)?.peers = peers;
        self.save()
    }

    async fn push(&mut self, session_id: Uuid, to_device_id: Uuid) -> Result<u64> {
        let d = self.device()?;
        let key = d.peer_key(to_device_id)?;
        let session_json = SessionStore::new(self.home)
            .snapshot_json(session_id)
            .map_err(|_| "无法读取会话，请刷新后重试")?;
        let updated_at = session_json["updated_at"]
            .as_str()
            .ok_or(STORAGE)?
            .to_owned();
        let revision = d
            .revisions
            .get(&session_id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(STORAGE)?;
        let snapshot = SessionSnapshot {
            session_id,
            updated_at,
            revision,
            session_json,
        };
        let envelope = seal(
            &d.keys()?,
            &key,
            d.device_id,
            to_device_id,
            &Payload::SessionSnapshot(snapshot),
        )
        .map_err(|_| KEY)?;
        let request = d
            .request(&self.http, reqwest::Method::POST, "messages")
            .json(&json!({"to_device_id":to_device_id, "envelope":envelope}));
        // Reserve before sending: even a timed-out POST may have been delivered.
        self.device
            .as_mut()
            .ok_or(STORAGE)?
            .revisions
            .insert(session_id, revision);
        self.save()?;
        send(request).await?;
        Ok(revision)
    }

    fn decrypt(&self, envelope: &EncryptedEnvelope) -> Option<SessionSnapshot> {
        let d = self.device.as_ref()?;
        if envelope.to_device != d.device_id {
            return None;
        }
        let key = d.peer_key(envelope.from_device).ok()?;
        match open(&d.keys().ok()?, &key, envelope).ok()? {
            Payload::SessionSnapshot(s) if envelope.session_id == Some(s.session_id) => Some(s),
            _ => None,
        }
    }

    async fn ack(&self, id: &str) -> Result<()> {
        let request = self.device()?.request(
            &self.http,
            reqwest::Method::POST,
            &format!("messages/{id}/ack"),
        );
        send(request.json(&json!({}))).await?;
        Ok(())
    }

    async fn pull(&mut self, running: impl Fn(Uuid) -> bool) -> Result<PullResult> {
        // Always request the unacknowledged queue, including earlier failed imports.
        self.peers().await?;
        let request = self
            .device()?
            .request(&self.http, reqwest::Method::GET, "messages?since=0");
        let messages: Vec<Value> = list(request, "messages").await?;
        let store = SessionStore::new(self.home);
        let mut result = PullResult::default();
        for value in messages {
            result.pending += 1;
            let Ok(message) = serde_json::from_value::<Message>(value) else {
                continue;
            };
            let message_id = match message.id {
                Value::Number(n) if n.is_u64() => n.to_string(),
                Value::String(s)
                    if !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
                {
                    s
                }
                _ => continue,
            };
            let Some(snapshot) = self.decrypt(&message.envelope) else {
                continue;
            };
            let Ok(updated_at) = snapshot.updated_at.parse::<DateTime<Utc>>() else {
                continue;
            };
            let id = snapshot.session_id;
            if running(id) {
                result.active = true;
                continue;
            }
            let previous = self
                .device()?
                .revisions
                .get(&id)
                .copied()
                .unwrap_or_default();
            let Ok(imported) = store.import_snapshot(
                id,
                updated_at,
                snapshot.revision > previous,
                &snapshot.session_json,
            ) else {
                continue;
            };
            if imported {
                self.device
                    .as_mut()
                    .ok_or(STORAGE)?
                    .revisions
                    .insert(id, previous.max(snapshot.revision));
                self.save()?;
                result.imported.push(id);
            } else {
                result.skipped.push(id);
            }
            result.pending -= 1;
            if self.ack(&message_id).await.is_err() {
                result.ack_failed += 1;
            }
        }
        Ok(result)
    }
}

fn valid_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests;
