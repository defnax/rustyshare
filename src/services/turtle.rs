//! Turtle router (service 0x0014), like libretroshare's `turtle/p3turtle.cc`:
//! - forwards tunnel requests, tunnel answers, tunnel data and searches of others
//! - digs own tunnels (for GXS tunnels / distant chat, distant mail, downloads) and
//!   answers tunnel requests for our own identities and files; the data of tunnels
//!   ending here goes to `gxs_tunnel.rs` (distant chat), `grouter.rs` (distant mail) or
//!   the file transfer service (`ft_turtle.rs`, anonymous downloads)
//! - file searches: answers with the files of folders shared for anonymous search and
//!   sends our own searches
//!
//! Tunnel ids like RetroShare: the requester sends a "partial tunnel id" made from the
//! hash and its location id, the answering side xors in its own part. Virtual peer id
//! of a tunnel ending here: the tunnel id (big endian) followed by 12 zero bytes.

use async_trait::async_trait;
use log::{debug, info, trace, warn};
use nanorand::{Rng, WyRand};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    select,
    sync::mpsc::{UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
    time::{interval, Interval},
};

use retroshare_compat::{
    basics::{Sha1CheckSum, SslId},
    serde::{from_retroshare_wire_result, to_retroshare_wire},
    services::{service_info::RsServiceInfo, turtle::*},
};

use crate::{
    low_level_parsing::{headers::ServiceHeader, Packet},
    model::{intercom::Intercom, DataCore},
    services::{
        grouter::{GRouter, GRouterCmd},
        ft_turtle::{self, FtCmd, FtEvent},
        gxs_tunnel::{GxsTunnels, Hash, TunnelCmd, TurtleAction, Vpid},
        Service,
    },
};

use ::retroshare_compat::services::ServiceType;

const TURTLE_SUB_TYPE_STRING_SEARCH_REQUEST: u8 = 0x01;
const TURTLE_SUB_TYPE_FT_SEARCH_RESULT: u8 = 0x02;
const TURTLE_SUB_TYPE_OPEN_TUNNEL: u8 = 0x03;
const TURTLE_SUB_TYPE_TUNNEL_OK: u8 = 0x04;
const TURTLE_SUB_TYPE_FILE_REQUEST: u8 = 0x07;
const TURTLE_SUB_TYPE_FILE_DATA: u8 = 0x08;
const TURTLE_SUB_TYPE_REGEXP_SEARCH_REQUEST: u8 = 0x09;
const TURTLE_SUB_TYPE_GENERIC_DATA: u8 = 0x0a;
const TURTLE_SUB_TYPE_GENERIC_SEARCH_REQUEST: u8 = 0x0b;
const TURTLE_SUB_TYPE_GENERIC_SEARCH_RESULT: u8 = 0x0c;
const TURTLE_SUB_TYPE_FILE_MAP: u8 = 0x10;
const TURTLE_SUB_TYPE_FILE_MAP_REQUEST: u8 = 0x11;
const TURTLE_SUB_TYPE_FILE_CRC: u8 = 0x12; // unused
const TURTLE_SUB_TYPE_FILE_CRC_REQUEST: u8 = 0x13; // unused
const TURTLE_SUB_TYPE_CHUNK_CRC: u8 = 0x14;
const TURTLE_SUB_TYPE_CHUNK_CRC_REQUEST: u8 = 0x15;
const TURTLE_SUB_TYPE_GENERIC_FAST_DATA: u8 = 0x16;

/// life time for tunnel requests in the cache.
const TUNNEL_REQUESTS_LIFE_TIME: Duration = Duration::from_secs(600);
/// maximum time during which we process/forward results for known tunnel requests
const TUNNEL_REQUESTS_RESULT_TIME: Duration = Duration::from_secs(20);
/// maximum life time of an unused tunnel.
const MAXIMUM_TUNNEL_IDLE_TIME: Duration = Duration::from_secs(60);
/// own hashes without tunnel: dig again after this time
const EMPTY_TUNNELS_DIGGING_TIME: Duration = Duration::from_secs(50);
/// TURTLE_MAX_SEARCH_DEPTH
const MAX_DEPTH: u16 = 6;
/// downloads look for more sources this often (REGULAR_TUNNEL_DIGGING_TIME)
const REGULAR_TUNNEL_DIGGING_TIME: Duration = Duration::from_secs(300);
/// SEARCH_REQUESTS_LIFE_TIME / SEARCH_REQUESTS_RESULT_TIME
const SEARCH_REQUESTS_LIFE_TIME: Duration = Duration::from_secs(600);
const SEARCH_REQUESTS_RESULT_TIME: Duration = Duration::from_secs(20);
/// MAX_ALLOWED_SR_IN_CACHE
const MAX_ALLOWED_SR_IN_CACHE: usize = 120;
/// TURTLE_MAX_SEARCH_REQ_ACCEPTED_SERIAL_SIZE (whole item)
const MAX_SEARCH_REQ_SIZE: usize = 200;
/// TURTLE_SEARCH_RESULT_MAX_HITS_DEFAULT (generic searches of other services)
const MAX_HITS_DEFAULT: u32 = 100;

/// A search we forwarded or sent (TurtleSearchRequestInfo).
struct SearchRequest {
    origin: End,
    time: Instant,
    result_count: u32,
    max_hits: u32,
}

/// Who uses a tunnel starting or ending here (RsTurtleClientService).
#[derive(Debug, Clone, Copy, PartialEq)]
enum Client {
    GxsTunnel,
    GRouter,
    /// file transfer (ftServer)
    Files,
}

/// One end of a tunnel: a friend, or we.
#[derive(Debug, Clone, PartialEq)]
enum End {
    Own,
    Peer(Arc<SslId>),
}

#[derive(Debug)]
struct TunnelRequest {
    /// who sent it to us (Own: we dug it)
    from: End,
    time: Instant,
    /// tunnel ids we got back for it
    responses: HashSet<u32>,
}

#[derive(Debug)]
struct Tunnel {
    /// side of the requester
    src: End,
    /// side of the answer
    dst: End,
    last_active: Instant,
    /// tunnels starting or ending here
    hash: Option<Hash>,
    vpid: Option<Vpid>,
    client: Option<Client>,
}

/// An own hash we dig tunnels for (TurtleHashInfo).
struct HashInfo {
    tunnels: Vec<u32>,
    last_request: u32,
    last_digg: Option<Instant>,
    /// dig again at the next chance (forceReDiggTunnels)
    force: bool,
    client: Client,
}

pub struct Turtle {
    rx: UnboundedReceiver<Intercom>,
    core: Arc<DataCore>,
    core_tx: UnboundedSender<Intercom>,

    rng: WyRand,
    own_id: Arc<SslId>,
    random_bias: u32,

    requests: HashMap<u32, TunnelRequest>,
    tunnels: HashMap<u32, Tunnel>,
    monitored: HashMap<Hash, HashInfo>,
    virtual_peers: HashMap<Vpid, u32>,

    gxs: GxsTunnels,
    cmd_rx: UnboundedReceiver<TunnelCmd>,
    grouter: GRouter,
    grouter_rx: UnboundedReceiver<GRouterCmd>,
    grouter_packets: UnboundedReceiver<Packet>,
    ft_rx: UnboundedReceiver<FtCmd>,
    searches: HashMap<u32, SearchRequest>,

    timer_maintenance: Interval,
    timer_second: Interval,
}

impl Turtle {
    pub async fn new(
        core: &Arc<DataCore>,
        core_tx: UnboundedSender<Intercom>,
        rx: UnboundedReceiver<Intercom>,
    ) -> Turtle {
        let mut rng = WyRand::new();
        let random_bias = rng.generate::<u32>();
        let (gxs, cmd_rx) = GxsTunnels::new(core, core_tx.clone()).await;
        let (grouter, grouter_rx, grouter_packets) = GRouter::new(core, core_tx.clone(), gxs.own_ids()).await;
        Turtle {
            rx,
            core: core.clone(),
            core_tx,

            rng,
            own_id: core.get_own_location().get_location_id(),
            random_bias,

            requests: HashMap::new(),
            tunnels: HashMap::new(),
            monitored: HashMap::new(),
            virtual_peers: HashMap::new(),

            gxs,
            cmd_rx,
            grouter,
            grouter_rx,
            grouter_packets,
            ft_rx: ft_turtle::commands(),
            searches: HashMap::new(),

            timer_maintenance: interval(Duration::from_secs(10)),
            timer_second: interval(Duration::from_secs(1)),
        }
    }

    fn send(&self, sub_type: u8, payload: Vec<u8>, to: Arc<SslId>) {
        let header = ServiceHeader::new(ServiceType::Turtle, sub_type, &payload);
        let _ = self.core_tx.send(Intercom::Send(Packet::new(header.into(), payload, to)));
    }

    fn connected_peers(&self) -> Vec<Arc<SslId>> {
        self.core
            .get_locations()
            .iter()
            .filter(|l| l.is_connected())
            .map(|l| l.get_location_id())
            .collect()
    }

    /// p3turtle::generatePersonalFilePrint()
    fn personal_print(&self, hash: &Hash, seed: u32, b: bool) -> u32 {
        let buff = hex::encode(hash) + &self.own_id.to_string();
        let mut res = seed;
        let mut decal: u32 = 0;
        for c in buff.bytes() {
            res = res.wrapping_add(7u32.wrapping_mul(c as u32)).wrapping_add(decal);
            decal = if b {
                decal.wrapping_mul(44497).wrapping_add(15641).wrapping_add(res % 86243)
            } else {
                decal.wrapping_mul(86243).wrapping_add(15649).wrapping_add(res % 44497)
            };
        }
        res
    }

    async fn handle_incoming(&mut self, header: &ServiceHeader, packet: Packet) {
        trace!("handle_incoming: {header:?}");
        match header.sub_type {
            TURTLE_SUB_TYPE_OPEN_TUNNEL => self.handle_open_tunnel(packet).await,
            TURTLE_SUB_TYPE_TUNNEL_OK => self.handle_tunnel_ok(packet).await,
            TURTLE_SUB_TYPE_GENERIC_DATA => self.handle_generic_data(packet, header.sub_type).await,
            TURTLE_SUB_TYPE_GENERIC_FAST_DATA => self.handle_generic_data(packet, header.sub_type).await,
            TURTLE_SUB_TYPE_STRING_SEARCH_REQUEST
            | TURTLE_SUB_TYPE_REGEXP_SEARCH_REQUEST
            | TURTLE_SUB_TYPE_GENERIC_SEARCH_REQUEST => self.handle_search_request(header.sub_type, packet),
            TURTLE_SUB_TYPE_FT_SEARCH_RESULT | TURTLE_SUB_TYPE_GENERIC_SEARCH_RESULT => {
                self.handle_search_result(header.sub_type, packet)
            }
            // file items of old, unencrypted tunnels: only passed on
            TURTLE_SUB_TYPE_FILE_REQUEST
            | TURTLE_SUB_TYPE_FILE_DATA
            | TURTLE_SUB_TYPE_FILE_MAP
            | TURTLE_SUB_TYPE_FILE_MAP_REQUEST
            | TURTLE_SUB_TYPE_CHUNK_CRC
            | TURTLE_SUB_TYPE_CHUNK_CRC_REQUEST => self.handle_generic_data(packet, header.sub_type).await,
            TURTLE_SUB_TYPE_FILE_CRC | TURTLE_SUB_TYPE_FILE_CRC_REQUEST => {
                debug!("{} should not be used (sent by {})", header.sub_type, packet.peer_id);
            }
            sub_type => debug!("received unknown sub type {sub_type}"),
        }
    }

    /// p3turtle::handleTunnelRequest()
    async fn handle_open_tunnel(&mut self, mut packet: Packet) {
        let Ok(item) = from_retroshare_wire_result::<TurtleOpenTunnelItem>(&mut packet.payload) else {
            return debug!("broken tunnel request from {}", packet.peer_id);
        };
        self.open_tunnel_request(item, End::Peer(packet.peer_id.clone())).await;
    }

    async fn open_tunnel_request(&mut self, mut item: TurtleOpenTunnelItem, from: End) {
        // bounce check
        if self.requests.contains_key(&item.request_id) {
            trace!("dropping bounced tunnel request {item}");
            return;
        }
        let own = from == End::Own;
        self.requests.insert(
            item.request_id,
            TunnelRequest { from: from.clone(), time: Instant::now(), responses: HashSet::new() },
        );

        // for us? (performLocalHashSearch: GXS tunnels to our identities)
        let hash: Hash = item.file_hash.0;
        if let End::Peer(peer) = &from {
            let client = if self.gxs.handle_tunnel_request(&hash) {
                Some(Client::GxsTunnel)
            } else if self.grouter.handle_tunnel_request(&hash) {
                Some(Client::GRouter)
            } else if ft_turtle::is_ours(&hash) {
                Some(Client::Files)
            } else {
                None
            };
            if let Some(client) = client {
                let tunnel_id = item.partial_tunnel_id ^ self.personal_print(&hash, self.random_bias, false);
                let ok = TurtleTunnelOkItem { tunnel_id, request_id: item.request_id };
                self.send(TURTLE_SUB_TYPE_TUNNEL_OK, to_retroshare_wire(&ok), peer.clone());
                let vpid = vpid_of(tunnel_id);
                self.tunnels.insert(
                    tunnel_id,
                    Tunnel {
                        src: from.clone(),
                        dst: End::Own,
                        last_active: Instant::now(),
                        hash: Some(hash),
                        vpid: Some(vpid),
                        client: Some(client),
                    },
                );
                self.virtual_peers.insert(vpid, tunnel_id);
                info!("tunnel {tunnel_id:08x} for one of our identities or files opened ({client:?})");
                match client {
                    Client::GxsTunnel => self.gxs.add_virtual_peer(hash, vpid, false).await,
                    Client::GRouter => self.grouter.add_virtual_peer(hash, vpid, false),
                    Client::Files => ft_turtle::event(FtEvent::Source { enc_hash: hash, vpid, client_side: false }),
                }
                self.run_actions().await;
                return;
            }
        }

        // forwarding by probability (keeps tunnels short, see forward());
        // own requests always go out
        if item.depth >= MAX_DEPTH || (!own && !self.forward()) {
            trace!("not forwarding tunnel request {item}");
            return;
        }
        // multi tunnel trick of RetroShare: a different half tunnel id per route
        item.partial_tunnel_id = self.personal_print(&hash, item.partial_tunnel_id ^ self.random_bias, true);
        if !own {
            item.depth += 1;
        }
        let payload = to_retroshare_wire(&item);
        let mut sent = 0;
        for peer in self.connected_peers() {
            if End::Peer(peer.clone()) == from {
                continue;
            }
            self.send(TURTLE_SUB_TYPE_OPEN_TUNNEL, payload.clone(), peer);
            sent += 1;
        }
        if own {
            debug!("digging tunnel {:08x} for {} through {sent} friends", item.request_id, hex::encode(hash));
        }
    }

    /// p3turtle::handleTunnelResult()
    async fn handle_tunnel_ok(&mut self, mut packet: Packet) {
        let Ok(item) = from_retroshare_wire_result::<TurtleTunnelOkItem>(&mut packet.payload) else {
            return debug!("broken tunnel ok from {}", packet.peer_id);
        };
        let Some(request) = self.requests.get_mut(&item.request_id) else {
            return trace!("no pending tunnel request for {:08x}", item.request_id);
        };
        if !request.responses.insert(item.tunnel_id) {
            return; // seen this answer before
        }
        if request.time.elapsed() > TUNNEL_REQUESTS_RESULT_TIME {
            return trace!("answer for tunnel request {:08x} came too late", item.request_id);
        }
        let origin = request.from.clone();
        let tunnel = self.tunnels.entry(item.tunnel_id).or_insert_with(|| Tunnel {
            src: origin.clone(),
            dst: End::Peer(packet.peer_id.clone()),
            last_active: Instant::now(),
            hash: None,
            vpid: None,
            client: None,
        });
        tunnel.last_active = Instant::now();

        match origin {
            End::Peer(origin) => {
                // not ours: send it back where the request came from
                let payload = to_retroshare_wire(&item);
                self.send(TURTLE_SUB_TYPE_TUNNEL_OK, payload, origin);
            }
            End::Own => {
                // one of our own requests: a new tunnel for that hash
                let Some((hash, info)) =
                    self.monitored.iter_mut().find(|(_, h)| h.last_request == item.request_id)
                else {
                    return debug!("tunnel ok for an own request of a hash we don't dig anymore");
                };
                let hash = *hash;
                let client = info.client;
                if !info.tunnels.contains(&item.tunnel_id) {
                    info.tunnels.push(item.tunnel_id);
                }
                let vpid = vpid_of(item.tunnel_id);
                if let Some(t) = self.tunnels.get_mut(&item.tunnel_id) {
                    t.hash = Some(hash);
                    t.vpid = Some(vpid);
                    t.client = Some(client);
                }
                self.virtual_peers.insert(vpid, item.tunnel_id);
                info!("tunnel {:08x} for {} is there", item.tunnel_id, hex::encode(hash));
                match client {
                    Client::GxsTunnel => self.gxs.add_virtual_peer(hash, vpid, true).await,
                    Client::GRouter => self.grouter.add_virtual_peer(hash, vpid, true),
                    Client::Files => ft_turtle::event(FtEvent::Source { enc_hash: hash, vpid, client_side: true }),
                }
                self.run_actions().await;
            }
        }
    }

    /// p3turtle::routeGenericTunnelItem(): generic data (0x0a) and fast data (0x16),
    /// both `u32 tunnel id, u32 size, data`; the old file items (also starting with the
    /// tunnel id) are only passed on
    async fn handle_generic_data(&mut self, mut packet: Packet, sub_type: u8) {
        let fast = sub_type == TURTLE_SUB_TYPE_GENERIC_FAST_DATA;
        let generic = fast || sub_type == TURTLE_SUB_TYPE_GENERIC_DATA;
        let p = &packet.payload;
        if p.len() < 8 {
            return;
        }
        let tunnel_id = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        let Some(tunnel) = self.tunnels.get_mut(&tunnel_id) else {
            return trace!("no tunnel {tunnel_id:08x}");
        };
        let from = End::Peer(packet.peer_id.clone());
        let to = if from == tunnel.dst {
            tunnel.src.clone()
        } else if from == tunnel.src {
            tunnel.dst.clone()
        } else {
            debug!("data for tunnel {tunnel_id:08x} from a wrong friend, dropping the tunnel");
            self.tunnels.remove(&tunnel_id);
            return;
        };
        tunnel.last_active = Instant::now();
        match to {
            End::Peer(peer) => {
                // forward unchanged
                packet.peer_id = peer;
                let _ = self.core_tx.send(Intercom::Send(packet));
            }
            End::Own => {
                if !generic {
                    return debug!("unencrypted file item {sub_type:#x} for tunnel {tunnel_id:08x}, dropped");
                }
                let size = u32::from_be_bytes([p[4], p[5], p[6], p[7]]) as usize;
                let Some(data) = p.get(8..8 + size).map(|d| d.to_vec()) else { return };
                let Some(vpid) = tunnel.vpid else { return };
                match tunnel.client {
                    Some(Client::GxsTunnel) => self.gxs.receive_turtle_data(vpid, &data, fast).await,
                    Some(Client::GRouter) => self.grouter.receive_turtle_data(vpid, &data).await,
                    Some(Client::Files) => {
                        if let Some(enc_hash) = tunnel.hash {
                            let client_side = tunnel.src == End::Own;
                            ft_turtle::event(FtEvent::Data { vpid, enc_hash, client_side, data });
                        }
                    }
                    None => {}
                }
                self.run_actions().await;
            }
        }
    }

    /// p3turtle::sendTurtleData()
    fn send_data(&mut self, vpid: &Vpid, data: Vec<u8>, fast: bool) {
        let Some(tunnel_id) = self.virtual_peers.get(vpid).copied() else {
            return debug!("no tunnel for virtual peer {}", hex::encode(vpid));
        };
        let Some(tunnel) = self.tunnels.get_mut(&tunnel_id) else { return };
        tunnel.last_active = Instant::now();
        let to = match (&tunnel.src, &tunnel.dst) {
            (End::Own, End::Peer(p)) | (End::Peer(p), End::Own) => p.clone(),
            _ => return,
        };
        let mut payload = tunnel_id.to_be_bytes().to_vec();
        payload.extend((data.len() as u32).to_be_bytes());
        payload.extend(data);
        let sub = if fast { TURTLE_SUB_TYPE_GENERIC_FAST_DATA } else { TURTLE_SUB_TYPE_GENERIC_DATA };
        self.send(sub, payload, to);
    }

    /// What the GXS tunnels and the global router asked for.
    async fn run_actions(&mut self) {
        let gxs = self.gxs.take_actions().into_iter().map(|a| (Client::GxsTunnel, a));
        let grouter = self.grouter.take_actions().into_iter().map(|a| (Client::GRouter, a));
        let all: Vec<_> = gxs.chain(grouter).collect();
        for (client, action) in all {
            match action {
                TurtleAction::Send { vpid, data, fast } => self.send_data(&vpid, data, fast),
                TurtleAction::Monitor(hash) => {
                    // p3turtle::monitorTunnels(): first digging soon
                    self.monitored.entry(hash).or_insert(HashInfo {
                        tunnels: vec![],
                        last_request: 0,
                        last_digg: None,
                        force: false,
                        client,
                    });
                }
                TurtleAction::StopMonitor(hash) => {
                    if let Some(info) = self.monitored.remove(&hash) {
                        for t in info.tunnels {
                            self.close_tunnel(t);
                        }
                    }
                }
                TurtleAction::StopDigging(hash) => {
                    // stopMonitoringTunnels(): the tunnels stay until they are idle
                    self.monitored.remove(&hash);
                }
                TurtleAction::Redigg(hash) => {
                    if let Some(info) = self.monitored.get_mut(&hash) {
                        info.force = true;
                    }
                }
            }
        }
    }

    /// p3turtle::diggTunnel()
    async fn dig(&mut self, hash: Hash) {
        let request_id = self.rng.generate::<u32>();
        if let Some(info) = self.monitored.get_mut(&hash) {
            info.last_request = request_id;
            info.last_digg = Some(Instant::now());
            info.force = false;
        }
        let item = TurtleOpenTunnelItem {
            file_hash: Sha1CheckSum(hash),
            request_id,
            partial_tunnel_id: self.personal_print(&hash, self.random_bias, true),
            depth: 0,
        };
        self.open_tunnel_request(item, End::Own).await;
    }

    /// p3turtle::manageTunnels(): every second, at most one own hash without tunnel
    async fn manage_tunnels(&mut self) {
        let due = self
            .monitored
            .iter()
            .filter(|(_, h)| {
                let since = |d: Duration| h.last_digg.map(|t| t.elapsed() >= d).unwrap_or(true);
                h.force
                    || (h.tunnels.is_empty() && since(EMPTY_TUNNELS_DIGGING_TIME))
                    // downloads look for more sources now and then
                    || (h.client == Client::Files && since(REGULAR_TUNNEL_DIGGING_TIME))
            })
            .min_by_key(|(_, h)| h.last_digg)
            .map(|(hash, _)| *hash);
        if let Some(hash) = due {
            self.dig(hash).await;
        }
    }

    /// p3turtle::locked_closeTunnel()
    fn close_tunnel(&mut self, tunnel_id: u32) {
        let Some(t) = self.tunnels.remove(&tunnel_id) else { return };
        if let Some(vpid) = t.vpid {
            self.virtual_peers.remove(&vpid);
            match (t.client, t.hash) {
                (Some(Client::GxsTunnel), _) => self.gxs.remove_virtual_peer(&vpid),
                (Some(Client::GRouter), Some(hash)) => self.grouter.remove_virtual_peer(&hash, &vpid),
                (Some(Client::Files), _) => ft_turtle::event(FtEvent::SourceGone { vpid }),
                _ => {}
            }
        }
        if let Some(hash) = t.hash {
            if let Some(info) = self.monitored.get_mut(&hash) {
                info.tunnels.retain(|x| *x != tunnel_id);
            }
        }
    }

    /// p3turtle::autoWash(): old requests and unused tunnels
    fn auto_wash(&mut self) {
        self.requests.retain(|_, r| r.time.elapsed() < TUNNEL_REQUESTS_LIFE_TIME);
        self.searches.retain(|_, r| r.time.elapsed() < SEARCH_REQUESTS_LIFE_TIME);
        let connected: HashSet<Arc<SslId>> = self.connected_peers().into_iter().collect();
        let old: Vec<u32> = self
            .tunnels
            .iter()
            .filter(|(_, t)| {
                let gone = |e: &End| matches!(e, End::Peer(p) if !connected.contains(p));
                t.last_active.elapsed() > MAXIMUM_TUNNEL_IDLE_TIME || gone(&t.src) || gone(&t.dst)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in old {
            trace!("closing tunnel {id:08x}");
            self.close_tunnel(id);
        }
    }

    /// What the file transfer asks for.
    fn handle_ft_cmd(&mut self, cmd: FtCmd) {
        match cmd {
            FtCmd::Monitor(hash) => {
                self.monitored.entry(hash).or_insert(HashInfo {
                    tunnels: vec![],
                    last_request: 0,
                    last_digg: None,
                    force: false,
                    client: Client::Files,
                });
            }
            FtCmd::StopMonitor(hash) => {
                if let Some(info) = self.monitored.remove(&hash) {
                    for t in info.tunnels {
                        self.close_tunnel(t);
                    }
                }
            }
            FtCmd::Send { vpid, data } => self.send_data(&vpid, data, false),
            FtCmd::Search { request_id, sub_type, payload } => {
                // p3turtle::turtleSearch(): like a request from us
                self.searches.insert(
                    request_id,
                    SearchRequest { origin: End::Own, time: Instant::now(), result_count: 0, max_hits: ft_turtle::MAX_HITS_FILES },
                );
                if let Some((_, depth, depth_at)) = ft_turtle::search_request_header(sub_type, &payload) {
                    let sent = self.forward_search(sub_type, &payload, request_id, depth, depth_at, &End::Own);
                    info!("search {request_id:08x} sent to {sent} friends");
                }
            }
        }
    }

    /// p3turtle::handleSearchRequest()
    fn handle_search_request(&mut self, sub_type: u8, packet: Packet) {
        let p = &packet.payload;
        let peer = packet.peer_id.clone();
        if p.len() + 8 > MAX_SEARCH_REQ_SIZE {
            return debug!("search request of {} bytes from {peer}, dropped", p.len() + 8);
        }
        let header = if sub_type == TURTLE_SUB_TYPE_GENERIC_SEARCH_REQUEST {
            (|| Some((ft_turtle::be_u32(p, 0)?, u16::from_be_bytes(p.get(4..6)?.try_into().ok()?), 4)))()
        } else {
            ft_turtle::search_request_header(sub_type, p)
        };
        let Some((request_id, depth, depth_at)) = header else {
            return debug!("broken search request from {peer}");
        };
        if self.searches.len() > MAX_ALLOWED_SR_IN_CACHE {
            return warn!("more than {MAX_ALLOWED_SR_IN_CACHE} search requests in cache, {peer} is probably flooding");
        }
        if self.searches.contains_key(&request_id) {
            return; // relayed by several friends
        }
        // our files (folders shared for anonymous search)
        let mut result_count = 0;
        let mut max_hits = MAX_HITS_DEFAULT;
        if sub_type != TURTLE_SUB_TYPE_GENERIC_SEARCH_REQUEST {
            max_hits = ft_turtle::MAX_HITS_FILES;
            let hits = ft_turtle::local_search(sub_type, p);
            if !hits.is_empty() {
                debug!("search {request_id:08x} from {peer}: {} of our files match", hits.len());
            }
            result_count = hits.len() as u32;
            for item in ft_turtle::result_items(request_id, &hits) {
                self.send(TURTLE_SUB_TYPE_FT_SEARCH_RESULT, item, peer.clone());
            }
        }
        let origin = End::Peer(peer);
        self.searches.insert(request_id, SearchRequest { origin: origin.clone(), time: Instant::now(), result_count, max_hits });
        if result_count >= max_hits {
            return;
        }
        let payload = p.clone();
        self.forward_search(sub_type, &payload, request_id, depth, depth_at, &origin);
    }

    /// passes a search on to the other friends (depth + 1, with RetroShare's random
    /// exceptions against depth sniffing)
    fn forward_search(&mut self, sub_type: u8, p: &[u8], request_id: u32, depth: u16, depth_at: usize, origin: &End) -> usize {
        let random_bypass = depth >= MAX_DEPTH && ((self.random_bias ^ request_id) & 0x7) == 2;
        let random_dshift = depth == 1 && ((self.random_bias ^ request_id) & 0x7) == 6;
        if depth >= MAX_DEPTH && !random_bypass {
            return 0;
        }
        let mut fwd = p.to_vec();
        let new_depth = if random_dshift { depth } else { depth + 1 };
        fwd[depth_at..depth_at + 2].copy_from_slice(&new_depth.to_be_bytes());
        let mut sent = 0;
        for peer in self.connected_peers() {
            if End::Peer(peer.clone()) == *origin {
                continue;
            }
            self.send(sub_type, fwd.clone(), peer);
            sent += 1;
        }
        sent
    }

    /// p3turtle::handleSearchResult()
    fn handle_search_result(&mut self, sub_type: u8, packet: Packet) {
        let p = &packet.payload;
        let Some(request_id) = ft_turtle::be_u32(p, 0) else { return };
        let Some(req) = self.searches.get_mut(&request_id) else {
            return trace!("search result for unknown request {request_id:08x}");
        };
        if req.time.elapsed() > SEARCH_REQUESTS_RESULT_TIME {
            return trace!("search result for {request_id:08x} came too late");
        }
        match req.origin.clone() {
            End::Own => {
                if sub_type != TURTLE_SUB_TYPE_FT_SEARCH_RESULT {
                    return;
                }
                let Some((_, hits)) = ft_turtle::parse_results(p) else {
                    return debug!("broken search result from {}", packet.peer_id);
                };
                req.result_count += hits.len() as u32;
                if let Some(mut f) = crate::files::files() {
                    f.add_search_results(request_id, hits.into_iter().map(|h| (h.name, h.size, h.hash)).collect());
                }
            }
            End::Peer(origin) => {
                if req.result_count >= req.max_hits {
                    return;
                }
                req.result_count += ft_turtle::result_count(sub_type, p);
                self.send(sub_type, p.clone(), origin);
            }
        }
    }

    fn forward(&mut self) -> bool {
        // Goal: tunnel should usually not exceed 6 hops
        // - drop probability: x
        // - (1-x)^6 <= (1-0.9) drop probability after 6 hop >= 90%
        // - x ~ 0.33 results in about 9% chance of a tunnel being longer than 6 hops
        self.rng.generate_range(0..100) > 66
    }
}

/// p3turtle::locked_addDistantPeer(): the tunnel id, then zeros
fn vpid_of(tunnel_id: u32) -> Vpid {
    let mut v = [0u8; 16];
    v[..4].copy_from_slice(&tunnel_id.to_be_bytes());
    v
}

#[async_trait]
impl Service for Turtle {
    fn get_id(&self) -> ServiceType {
        ServiceType::Turtle
    }

    fn get_service_info(&self) -> RsServiceInfo {
        RsServiceInfo::new(self.get_id().into(), "turtle")
    }

    fn run(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks: u64 = 0;
            loop {
                select! {
                    msg = self.rx.recv() => {
                        match msg {
                            Some(Intercom::Receive(packet)) => {
                                let _t = crate::watchdog::time("turtle.packet");
                                let header: ServiceHeader = packet.header.to_owned().into();
                                self.handle_incoming(&header, packet).await;
                            }
                            Some(msg) => warn!("unexpected message: {msg:?}"),
                            None => break, // channel closed: stop instead of spinning
                        }
                    }
                    cmd = self.cmd_rx.recv() => {
                        if let Some(cmd) = cmd {
                            self.gxs.handle_cmd(cmd).await;
                            self.run_actions().await;
                        }
                    }
                    cmd = self.grouter_rx.recv() => {
                        if let Some(cmd) = cmd {
                            self.grouter.handle_cmd(cmd).await;
                            self.run_actions().await;
                        }
                    }
                    cmd = self.ft_rx.recv() => {
                        if let Some(cmd) = cmd {
                            self.handle_ft_cmd(cmd);
                        }
                    }
                    packet = self.grouter_packets.recv() => {
                        if let Some(packet) = packet {
                            let _t = crate::watchdog::time("grouter.packet");
                            self.grouter.receive_packet(packet).await;
                            self.run_actions().await;
                        }
                    }
                    _ = self.timer_second.tick() => {
                        let _t = crate::watchdog::time("turtle.tick");
                        ticks += 1;
                        self.manage_tunnels().await;
                        self.gxs.tick();
                        self.grouter.tick().await;
                        if ticks % 30 == 1 {
                            self.gxs.refresh_names().await;
                        }
                        self.run_actions().await;
                    }
                    _ = self.timer_maintenance.tick() => {
                        self.auto_wash();
                        self.run_actions().await;
                    }
                }
            }
        })
    }
}
