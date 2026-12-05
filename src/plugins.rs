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
//! - to the plugin: `hello` {api, ownId, ownName, ownIds}; `peers` {online: [{id, name}]};
//!   `packet` {peer, service, subType, data (base64)} for its services;
//!   `request` {id, method, params} from its page; `stop`
//! - from the plugin: `send` {peer, service, subType, data}; `reply` {id, result}
//!   to a request; `event` {data} for its page; `log` {level, msg};
//!   `notify` {text, title?} for a popup in the main window; `badge` {count} for the
//!   number on its tab
//! - GXS tunnels (encrypted connections between identities, through friends of
//!   friends), for the ids in `tunnelServices`: from the plugin `tunnelOpen` {to, own?,
//!   service, ref}, `tunnelSend` {tunnel, service, data}, `tunnelClose` {tunnel,
//!   service}; to the plugin `tunnelOpened` {ref, to, own, tunnel, error?},
//!   `tunnelStatus` {tunnel, service, status: up / down / closed, from, own} and
//!   `tunnelData` {tunnel, service, from, own, data}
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
/// popups for the main window, kept per plugin
const MAX_NOTICES: usize = 20;
/// numbers the popups of all plugins
static NOTICE_SEQ: AtomicU64 = AtomicU64::new(1);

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
        parse_number(&self.id).and_then(|n| u16::try_from(n).ok())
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
    /// GXS tunnel client service ids ("0xc4e5" or numbers), like
    /// RsGxsTunnelService::registerClientService()
    #[serde(default, rename = "tunnelServices")]
    pub tunnel_services: Vec<Value>,
}

/// "0xc4e5" or a number
fn parse_number(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            }
        }
        _ => None,
    }
}

impl Manifest {
    pub fn tunnel_ids(&self) -> Vec<u32> {
        self.tunnel_services.iter().filter_map(parse_number).filter_map(|n| u32::try_from(n).ok()).collect()
    }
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
    notices: Mutex<VecDeque<(u64, Value)>>,
    badge: AtomicU64,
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
    /// the number on the plugin's tab (0 when it isn't running)
    pub fn badge(&self) -> u64 {
        if matches!(self.state(), RunState::Running) {
            self.badge.load(Ordering::Relaxed)
        } else {
            0
        }
    }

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
    fn from_plugin(self: &Arc<Self>, line: &str, core_tx: &UnboundedSender<Intercom>) {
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
            "notify" => {
                let text = msg["text"].as_str().unwrap_or("").trim();
                if text.is_empty() {
                    return;
                }
                let n = NOTICE_SEQ.fetch_add(1, Ordering::Relaxed);
                let notice = json!({
                    "seq": n,
                    "plugin": self.manifest.name,
                    "title": msg["title"].as_str().unwrap_or(""),
                    "text": text.chars().take(300).collect::<String>(),
                });
                let mut list = self.notices.lock().unwrap_or_else(|e| e.into_inner());
                list.push_back((n, notice));
                while list.len() > MAX_NOTICES {
                    list.pop_front();
                }
            }
            "badge" => self.badge.store(msg["count"].as_u64().unwrap_or(0), Ordering::Relaxed),
            "tunnelOpen" | "tunnelSend" | "tunnelClose" => self.tunnel_command(&msg),
            other => debug!("[plugin {}] unknown message '{other}'", self.manifest.name),
        }
    }
}

impl Plugin {
    /// the plugin's GXS tunnel commands, see the top of the file
    fn tunnel_command(self: &Arc<Self>, msg: &Value) {
        use crate::services::gxs_tunnel::{command, TunnelCmd};
        let Some(service) = msg["service"].as_u64().and_then(|s| u32::try_from(s).ok()) else { return };
        if !self.manifest.tunnel_ids().contains(&service) {
            return warn!("[plugin {}] tunnel service {service:#x} is not in its tunnelServices", self.manifest.name);
        }
        let tunnel = || -> Option<[u8; 16]> { hex::decode(msg["tunnel"].as_str()?).ok()?.try_into().ok() };
        match msg["type"].as_str().unwrap_or("") {
            "tunnelOpen" => {
                let to = parse_gxs(msg["to"].as_str().unwrap_or(""));
                let own = msg["own"].as_str().and_then(parse_gxs);
                let reference = msg.get("ref").cloned().unwrap_or(Value::Null);
                let to_text = msg["to"].as_str().unwrap_or("").to_owned();
                let me = self.clone();
                let Some(to) = to else {
                    me.write(json!({ "type": "tunnelOpened", "ref": reference, "to": to_text, "service": service, "error": "invalid identity" }));
                    return;
                };
                let (tx, rx) = oneshot::channel();
                if !command(TunnelCmd::PluginOpen { to, from: own, service, reply: tx }) {
                    me.write(json!({ "type": "tunnelOpened", "ref": reference, "to": to_text, "service": service, "error": "tunnels are not running" }));
                    return;
                }
                tokio::spawn(async move {
                    let answer = match rx.await {
                        Ok(Ok((tunnel, own))) => json!({ "type": "tunnelOpened", "ref": reference, "to": to_text, "service": service, "tunnel": tunnel, "own": own }),
                        Ok(Err(e)) => json!({ "type": "tunnelOpened", "ref": reference, "to": to_text, "service": service, "error": e }),
                        Err(_) => json!({ "type": "tunnelOpened", "ref": reference, "to": to_text, "service": service, "error": "no answer" }),
                    };
                    me.write(answer);
                });
            }
            "tunnelSend" => {
                let Some(tunnel) = tunnel() else { return };
                let data = base64::decode(msg["data"].as_str().unwrap_or("")).unwrap_or_default();
                command(TunnelCmd::PluginSend { tunnel, service, data });
            }
            _ => {
                let Some(tunnel) = tunnel() else { return };
                command(TunnelCmd::PluginClose { tunnel, service });
            }
        }
    }
}

fn parse_gxs(s: &str) -> Option<retroshare_compat::basics::GxsId> {
    let b = hex::decode(s.trim()).ok()?;
    Some(retroshare_compat::basics::GxsId(b.try_into().ok()?))
}

/// the running plugin that handles this GXS tunnel service
fn tunnel_plugin(service: u32) -> Option<Arc<Plugin>> {
    manager()?
        .plugins
        .iter()
        .find(|p| p.active && matches!(p.state(), RunState::Running) && p.manifest.tunnel_ids().contains(&service))
        .cloned()
}

/// does a running plugin take data of this GXS tunnel service?
pub fn tunnel_client(service: u32) -> bool {
    tunnel_plugin(service).is_some()
}

/// data that came through a tunnel for a plugin's service
pub fn tunnel_data(service: u32, tunnel: &str, from: &str, own: &str, data: &[u8]) {
    if let Some(p) = tunnel_plugin(service) {
        p.write(json!({ "type": "tunnelData", "tunnel": tunnel, "service": service, "from": from, "own": own, "data": base64::encode(data) }));
    }
}

/// a plugin's tunnel went up, down or closed
pub fn tunnel_status(service: u32, tunnel: &str, status: &str, from: &str, own: &str) {
    if let Some(p) = tunnel_plugin(service) {
        p.write(json!({ "type": "tunnelStatus", "tunnel": tunnel, "service": service, "status": status, "from": from, "own": own }));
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

/// the popups of all plugins since `after`, and the newest number
pub fn notices_after(after: u64) -> (u64, Vec<Value>) {
    let mut res: Vec<(u64, Value)> = Vec::new();
    for p in manager().map(|m| m.plugins.as_slice()).unwrap_or(&[]) {
        let list = p.notices.lock().unwrap_or_else(|e| e.into_inner());
        res.extend(list.iter().filter(|(n, _)| *n > after).cloned());
    }
    res.sort_by_key(|(n, _)| *n);
    let last = NOTICE_SEQ.load(Ordering::Relaxed) - 1;
    (last.max(after), res.into_iter().map(|(_, v)| v).collect())
}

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
            notices: Mutex::new(VecDeque::new()),
            badge: AtomicU64::new(0),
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
        // our identities (for GXS tunnels)
        let own_ids: Vec<Value> = core
            .get_service_data()
            .gxs_id()
            .get_group_meta_all()
            .await
            .into_iter()
            .filter(|g| g.subscribe_flags.contains(retroshare_compat::gxs::sqlite::types::SubscribeFlags::ADMIN))
            .map(|g| json!({ "id": g.group_id.to_string(), "name": g.group_name }))
            .collect();
        plugin.write(json!({
            "type": "hello", "api": API,
            "ownId": own.get_location_id().to_string(),
            "ownName": format!("{} ({})", core.get_own_person().get_name(), own.get_name()),
            "ownIds": own_ids,
            "services": plugin.service_ids(),
            "tunnelServices": plugin.manifest.tunnel_ids(),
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
