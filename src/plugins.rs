//! Plugins: separate programs that add features to rustyshare, in any language.
//!
//! RetroShare's own plugins are C++ libraries built against libretroshare and Qt, so
//! rustyshare can't load them. A rustyshare plugin instead speaks the same wire
//! protocol as the RetroShare plugin (same service id and items), so both talk to
//! each other between friends.
//!
//! A plugin is a folder in `plugins/` (next to `webui/`, or `RUSTYSHARE_PLUGINS`)
//! with a `plugin.json`:
//!
//! ```json
//! { "name": "ping", "description": "…", "version": "1.0", "author": "…",
//!   "command": ["python", "ping.py"],
//!   "services": [ { "id": "0xc0de", "name": "rustyshare ping", "major": 1, "minor": 0 } ],
//!   "page": "index.html" }
//! ```
//!
//! rustyshare starts the command (in the plugin's folder) when the plugin is enabled
//! (Settings > Plugins, applies after a restart) and talks to it with one JSON object
//! per line on its stdin / stdout:
//!
//! - to the plugin: `hello` {api, ownId, ownName}; `peers` {online: [{id, name}]};
//!   `packet` {peer, service, subType, data (base64)} for its services;
//!   `request` {id, method, params} from its page; `stop`
//! - from the plugin: `send` {peer, service, subType, data}; `reply` {id, result}
//!   to a request; `event` {data} for its page; `log` {level, msg}
//!
//! Its services are announced to friends like built-in ones (service info), so a
//! RetroShare friend with the matching plugin sends it packets. Its page (static
//! files of the folder) gets a tab in the web UI and calls
//! `/rustyshare/plugins/<name>/call` and `/rustyshare/plugins/<name>/events`.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    process::Stdio,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use log::{debug, info, warn};
use retroshare_compat::{
    basics::SslId,
    services::{register_plugin_service, service_info::RsServiceInfo, ServiceType},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::{mpsc::UnboundedSender, oneshot},
};

use crate::{
    low_level_parsing::{headers::ServiceHeader, Packet},
    model::{intercom::Intercom, DataCore},
};

/// version of the line protocol, sent in `hello`
const API: u32 = 1;
const SETTINGS_FILE: &str = "rustyshare_plugins.json";
/// events kept for the page
const MAX_EVENTS: usize = 500;

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct ServiceDef {
    /// "0xc4e5" or a number
    pub id: Value,
    pub name: String,
    #[serde(default = "one")]
    pub major: u16,
    #[serde(default)]
    pub minor: u16,
    #[serde(default = "one", rename = "minMajor")]
    pub min_major: u16,
    #[serde(default, rename = "minMinor")]
    pub min_minor: u16,
}
fn one() -> u16 {
    1
}

impl ServiceDef {
    fn number(&self) -> Option<u16> {
        match &self.id {
            Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
            Value::String(s) => {
                let s = s.trim();
                match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    Some(h) => u16::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }
            }
            _ => None,
        }
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Manifest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    /// program and arguments, started in the plugin's folder
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub services: Vec<ServiceDef>,
    /// the plugin's page in its folder (a tab in the web UI)
    #[serde(default)]
    pub page: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "lowercase", tag = "state", content = "detail")]
pub enum RunState {
    Disabled,
    Starting,
    Running,
    Stopped(String),
}

pub struct Plugin {
    pub manifest: Manifest,
    pub dir: PathBuf,
    /// enabled when rustyshare started (services can't change while running)
    pub active: bool,
    /// (our service type, real id)
    services: Vec<(ServiceType, u16)>,
    state: Mutex<RunState>,
    stdin: Mutex<Option<UnboundedSender<String>>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    events: Mutex<VecDeque<(u64, Value)>>,
    log: Mutex<VecDeque<String>>,
    next: AtomicU64,
}

impl Plugin {
    fn write(&self, msg: Value) -> bool {
        match self.stdin.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(tx) => tx.send(msg.to_string()).is_ok(),
            None => false,
        }
    }

    fn add_log(&self, line: String) {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        log.push_back(line);
        while log.len() > 200 {
            log.pop_front();
        }
    }

    fn set_state(&self, s: RunState) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }

    pub fn state(&self) -> RunState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// a packet of one of its services from a friend
    fn deliver(&self, packet: Packet) {
        let header: ServiceHeader = packet.header.to_owned().into();
        let service = u16::from(header.service);
        self.write(json!({
            "type": "packet",
            "peer": packet.peer_id.to_string(),
            "service": service,
            "subType": header.sub_type,
            "data": base64::encode(&packet.payload),
        }));
    }

    /// a request from the plugin's page; waits for the plugin's reply
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        if !matches!(self.state(), RunState::Running) {
            return Err(format!("{} is not running", self.manifest.name));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
        if !self.write(json!({ "type": "request", "id": id, "method": method, "params": params })) {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            return Err("the plugin is not running".into());
        }
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(v)) => Ok(v),
            _ => {
                self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                Err("the plugin did not answer".into())
            }
        }
    }

    /// events for the page newer than `after`: (last sequence number, events)
    pub fn events_after(&self, after: u64) -> (u64, Vec<Value>) {
        let ev = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let last = ev.back().map(|(n, _)| *n).unwrap_or(after);
        (last.max(after), ev.iter().filter(|(n, _)| *n > after).map(|(_, v)| v.clone()).collect())
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    pub fn service_ids(&self) -> Vec<u16> {
        self.services.iter().map(|(_, id)| *id).collect()
    }

    /// handles one line the plugin wrote
    fn from_plugin(&self, line: &str, core_tx: &UnboundedSender<Intercom>) {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                // not a message: keep it as log output
                self.add_log(line.to_owned());
                return;
            }
        };
        match msg["type"].as_str().unwrap_or("") {
            "send" => {
                let Some(service) = msg["service"].as_u64().and_then(|s| u16::try_from(s).ok()) else { return };
                // only its own services
                let Some((ty, _)) = self.services.iter().find(|(_, id)| *id == service) else {
                    warn!("[plugin {}] tried to send for service {service:#06x} it doesn't own", self.manifest.name);
                    return;
                };
                let Some(peer) = parse_ssl(msg["peer"].as_str().unwrap_or("")) else { return };
                let sub_type = msg["subType"].as_u64().unwrap_or(1) as u8;
                let payload = base64::decode(msg["data"].as_str().unwrap_or("")).unwrap_or_default();
                let header = ServiceHeader::new(*ty, sub_type, &payload);
                let _ = core_tx.send(Intercom::Send(Packet::new(header.into(), payload, Arc::new(peer))));
            }
            "reply" => {
                let id = msg["id"].as_u64().unwrap_or(u64::MAX);
                if let Some(tx) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
                    let _ = tx.send(msg.get("result").cloned().unwrap_or(Value::Null));
                }
            }
            "event" => {
                let n = self.next.fetch_add(1, Ordering::Relaxed);
                let mut ev = self.events.lock().unwrap_or_else(|e| e.into_inner());
                ev.push_back((n, msg.get("data").cloned().unwrap_or(Value::Null)));
                while ev.len() > MAX_EVENTS {
                    ev.pop_front();
                }
            }
            "log" => {
                let text = msg["msg"].as_str().unwrap_or("").to_owned();
                match msg["level"].as_str().unwrap_or("info") {
                    "error" | "warn" => warn!("[plugin {}] {text}", self.manifest.name),
                    "debug" => debug!("[plugin {}] {text}", self.manifest.name),
                    _ => info!("[plugin {}] {text}", self.manifest.name),
                }
                self.add_log(text);
            }
            other => debug!("[plugin {}] unknown message '{other}'", self.manifest.name),
        }
    }
}

fn parse_ssl(s: &str) -> Option<SslId> {
    let b = hex::decode(s.trim()).ok()?;
    Some(SslId(b.try_into().ok()?))
}

#[derive(Deserialize, Serialize, Default)]
struct Settings {
    #[serde(default)]
    enabled: Vec<String>,
}

pub struct Manager {
    pub dir: PathBuf,
    settings_file: PathBuf,
    enabled: Mutex<HashSet<String>>,
    pub plugins: Vec<Arc<Plugin>>,
}

static MANAGER: OnceLock<Manager> = OnceLock::new();

pub fn manager() -> Option<&'static Manager> {
    MANAGER.get()
}

/// The plugins folder: RUSTYSHARE_PLUGINS, else `plugins/` next to `webui/`.
fn plugins_dir() -> PathBuf {
    std::env::var_os("RUSTYSHARE_PLUGINS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/plugins")))
}

/// Reads the plugins and which are enabled; gives the services of the enabled ones
/// their slots. Must run before the core services are created.
pub fn load(config_dir: PathBuf) {
    let dir = plugins_dir();
    let settings_file = config_dir.join(SETTINGS_FILE);
    let settings: Settings = std::fs::read(&settings_file)
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default();
    let enabled: HashSet<String> = settings.enabled.into_iter().collect();

    let mut plugins = vec![];
    let mut entries: Vec<_> = std::fs::read_dir(&dir).map(|r| r.flatten().collect()).unwrap_or_default();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(data) = std::fs::read(path.join("plugin.json")) else { continue };
        let manifest: Manifest = match serde_json::from_slice(&data) {
            Ok(m) => m,
            Err(err) => {
                warn!("[plugins] {}: can't read plugin.json: {err}", path.display());
                continue;
            }
        };
        if manifest.name.is_empty() || plugins.iter().any(|p: &Arc<Plugin>| p.manifest.name == manifest.name) {
            warn!("[plugins] {}: missing or duplicate name", path.display());
            continue;
        }
        let active = enabled.contains(&manifest.name);
        let mut services = vec![];
        if active {
            for def in &manifest.services {
                match def.number().and_then(|id| register_plugin_service(id).map(|ty| (ty, id))) {
                    Some(s) => services.push(s),
                    None => warn!("[plugins] {}: can't use service {:?} (built-in id or too many plugin services)", manifest.name, def.id),
                }
            }
        }
        info!("[plugins] found {} {} ({})", manifest.name, manifest.version, if active { "enabled" } else { "disabled" });
        plugins.push(Arc::new(Plugin {
            manifest,
            dir: path,
            active,
            services,
            state: Mutex::new(if active { RunState::Starting } else { RunState::Disabled }),
            stdin: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::new()),
            log: Mutex::new(VecDeque::new()),
            next: AtomicU64::new(1),
        }));
    }
    let _ = MANAGER.set(Manager { dir, settings_file, enabled: Mutex::new(enabled), plugins });
}

impl Manager {
    pub fn get(&self, name: &str) -> Option<&Arc<Plugin>> {
        self.plugins.iter().find(|p| p.manifest.name == name)
    }

    pub fn is_enabled(&self, name: &str) -> bool {
        self.enabled.lock().unwrap_or_else(|e| e.into_inner()).contains(name)
    }

    /// takes effect at the next start of rustyshare
    pub fn set_enabled(&self, name: &str, on: bool) -> Result<(), String> {
        let mut enabled = self.enabled.lock().unwrap_or_else(|e| e.into_inner());
        if on {
            enabled.insert(name.to_owned());
        } else {
            enabled.remove(name);
        }
        let mut list: Vec<String> = enabled.iter().cloned().collect();
        list.sort();
        let data = serde_json::to_vec_pretty(&Settings { enabled: list }).map_err(|e| e.to_string())?;
        std::fs::write(&self.settings_file, data).map_err(|e| e.to_string())
    }
}

/// The services of the running plugins, for the core: (type, info, receiver task).
pub fn core_services(core_tx: &UnboundedSender<Intercom>) -> Vec<(ServiceType, UnboundedSender<Intercom>, RsServiceInfo, tokio::task::JoinHandle<()>)> {
    let Some(m) = manager() else { return vec![] };
    let mut out = vec![];
    for plugin in m.plugins.iter().filter(|p| p.active) {
        for (ty, id) in &plugin.services {
            let def = plugin.manifest.services.iter().find(|d| d.number() == Some(*id)).cloned();
            let Some(def) = def else { continue };
            let mut info = RsServiceInfo::new(*id, &def.name);
            info.m_version_major = def.major;
            info.m_version_minor = def.minor;
            info.m_min_version_major = def.min_major;
            info.m_min_version_minor = def.min_minor;
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Intercom>();
            let p = plugin.clone();
            let handle = tokio::spawn(async move {
                while let Some(msg) = rx.recv().await {
                    if let Intercom::Receive(packet) = msg {
                        p.deliver(packet);
                    }
                }
            });
            let _ = core_tx; // packets from the plugin go out in `run()`
            out.push((*ty, tx, info, handle));
        }
    }
    out
}

/// Starts the enabled plugins and tells them which friends are online.
pub fn start(core: Arc<DataCore>, core_tx: UnboundedSender<Intercom>) {
    let Some(m) = manager() else { return };
    for plugin in m.plugins.iter().filter(|p| p.active).cloned() {
        tokio::spawn(run(plugin, core.clone(), core_tx.clone()));
    }
}

async fn online_peers(core: &DataCore) -> Vec<Value> {
    let peers: Vec<Arc<SslId>> = core.get_connected_peers().lock().await.0.keys().cloned().collect();
    peers
        .into_iter()
        .map(|id| {
            let name = core
                .get_location_by_id(id.clone())
                .map(|l| format!("{} ({})", l.get_person().get_name(), l.get_name()))
                .unwrap_or_default();
            json!({ "id": id.to_string(), "name": name })
        })
        .collect()
}

/// Runs one plugin; restarts it (after a pause) when it exits.
async fn run(plugin: Arc<Plugin>, core: Arc<DataCore>, core_tx: UnboundedSender<Intercom>) {
    let name = plugin.manifest.name.clone();
    let mut pause = 5;
    loop {
        let Some((program, args)) = plugin.manifest.command.split_first() else {
            plugin.set_state(RunState::Stopped("no command in plugin.json".into()));
            return;
        };
        plugin.set_state(RunState::Starting);
        let child = tokio::process::Command::new(program)
            .args(args)
            .current_dir(&plugin.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(err) => {
                let text = format!("can't start '{program}': {err}");
                warn!("[plugin {name}] {text}");
                plugin.add_log(text.clone());
                plugin.set_state(RunState::Stopped(text));
                return;
            }
        };
        info!("[plugin {name}] started");
        plugin.set_state(RunState::Running);

        // writer: one line per message
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        *plugin.stdin.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let mut stdin = child.stdin.take().expect("piped");
        let writer = tokio::spawn(async move {
            while let Some(mut line) = rx.recv().await {
                line.push('\n');
                if stdin.write_all(line.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                    break;
                }
            }
        });
        // stderr goes to the log
        if let Some(stderr) = child.stderr.take() {
            let p = plugin.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    debug!("[plugin {}] {line}", p.manifest.name);
                    p.add_log(line);
                }
            });
        }

        let own = core.get_own_location();
        plugin.write(json!({
            "type": "hello", "api": API,
            "ownId": own.get_location_id().to_string(),
            "ownName": format!("{} ({})", core.get_own_person().get_name(), own.get_name()),
            "services": plugin.service_ids(),
        }));

        let mut stdout = BufReader::new(child.stdout.take().expect("piped")).lines();
        let mut last_peers = Value::Null;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                line = stdout.next_line() => match line {
                    Ok(Some(line)) => plugin.from_plugin(&line, &core_tx),
                    _ => break, // closed: the plugin ended
                },
                _ = tick.tick() => {
                    let peers = Value::Array(online_peers(&core).await);
                    if peers != last_peers {
                        plugin.write(json!({ "type": "peers", "online": peers }));
                        last_peers = peers;
                    }
                }
            }
        }
        *plugin.stdin.lock().unwrap_or_else(|e| e.into_inner()) = None;
        writer.abort();
        let status = child.wait().await.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string());
        let text = format!("ended ({status}), restarting in {pause} s");
        warn!("[plugin {name}] {text}");
        plugin.add_log(text.clone());
        plugin.set_state(RunState::Stopped(text));
        // answer waiting page requests
        for (_, tx) in plugin.pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            let _ = tx.send(json!({ "error": "the plugin ended" }));
        }
        tokio::time::sleep(Duration::from_secs(pause)).await;
        pause = (pause * 2).min(300);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_ids() {
        let d = |v: Value| ServiceDef { id: v, name: "x".into(), major: 1, minor: 0, min_major: 1, min_minor: 0 };
        assert_eq!(d(json!("0xc4e5")).number(), Some(0xc4e5));
        assert_eq!(d(json!(50405)).number(), Some(0xc4e5));
        assert_eq!(d(json!("nope")).number(), None);
        assert!(register_plugin_service(0x0215).is_none()); // forums: built-in
        let ty = register_plugin_service(0xc4e5).unwrap();
        assert_eq!(u16::from(ty), 0xc4e5);
        assert_eq!(ServiceType::from(0xc4e5u16), ty);
    }
}
