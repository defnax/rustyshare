use std::{collections::hash_map::HashMap, sync::Arc};

pub mod banlist;
pub mod bwctrl;
pub mod chat;
pub mod reputation;
pub mod discovery;
pub mod file_lists;
pub mod file_transfer;
pub mod ft_turtle;
pub mod gxs_channels;
pub mod grouter;
pub mod gxs_posted;
pub mod gxs_circles;
pub mod gxs_trans;
pub mod gxs_wire;
pub mod gxs_tunnel;
pub mod gxs_forums;
pub mod mail;
pub mod gxs_id;
pub mod heartbeat;
pub mod rtt;
pub mod service_info;
pub mod status;
pub mod turtle;

use ::retroshare_compat::services::ServiceType;
use async_trait::async_trait;
use log::{trace, warn};
use retroshare_compat::{
    basics::{PeerId, RsPacket},
    gxs::sqlite::database::GxsDatabase,
    services::service_info::RsServiceInfo,
};
use serde::Serialize;
use tokio::{
    sync::mpsc::{unbounded_channel, UnboundedSender},
    task::JoinHandle,
};

use crate::{
    gxs::gxs_backend::GxsShared,
    low_level_parsing::{
        headers::{Header, ServiceHeader},
        Packet,
    },
    model::{intercom::Intercom, DataCore},
};

#[macro_export]
macro_rules! send_to_peer {
    ($self:expr, $packet:expr) => {
        // the connection may just have closed (e.g. the friend refused us):
        // nothing to send to anymore, that's not an error
        let _ = $self.peer_tx.send(Intercom::Send($packet));
    };
}
#[macro_export]
macro_rules! send_to_core {
    ($self:expr, $packet:expr) => {
        $self
            .core_tx
            .send(Intercom::Send($packet))
            .expect("failed to send to peer");
    };
}

macro_rules! create_service {
    // peer services
    (PEER: $services:expr, $core_tx:expr, $peer_tx:expr, $ty:ident, $module:ident :: $class:ident) => {
        let _ = ::retroshare_compat::services::ServiceType::$ty; // this makes $ty having the correct color
        let (tx, rx) = unbounded_channel();
        let s = Box::new($module::$class::new($core_tx.to_owned(), $peer_tx.to_owned(), rx));
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        $services.add_service(ty, tx, info, handle);
    };

    (CORE: $services:expr, $data_core:expr , $core_tx:expr, $ty:ident, $module:ident :: $class:ident) => {
        let _ = ::retroshare_compat::services::ServiceType::$ty; // this makes $ty having the correct color
        let (tx, rx) = unbounded_channel();
        let s = Box::new($module::$class::new($data_core, $core_tx.clone(), rx).await);
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        $services.add_service(ty, tx, info, handle);
    }

}

// Test for a more streamlined sending system
// See services/status.rs
#[allow(dead_code)]
fn build_packet<T>(item: &T, peer: Arc<PeerId>) -> Packet
where
    T: Serialize + RsPacket,
{
    let service = item.get_service();
    let sub_type = item.get_sub_type();
    let payload = retroshare_compat::serde::to_retroshare_wire(item);
    let header = ServiceHeader::new(service.into(), sub_type, &payload);
    let p = Packet::new(header.into(), payload, peer);
    p
}

#[allow(dead_code)]
fn build_packet_without_location<T>(item: &T) -> Packet
where
    T: Serialize + RsPacket,
{
    let service = item.get_service();
    let sub_type = item.get_sub_type();
    let payload = retroshare_compat::serde::to_retroshare_wire(item);
    let header = ServiceHeader::new(service.into(), sub_type, &payload);
    let p = Packet::new_without_location(header.into(), payload);
    p
}

#[async_trait]
pub trait Service {
    fn get_id(&self) -> ServiceType;
    fn get_service_info(&self) -> RsServiceInfo;
    // async fn handle_packet(&self, packet: Packet) -> HandlePacketResult;
    // async fn tick(
    //     &mut self,
    //     stats: &mut StatsCollection,
    //     timers: &mut Timers,
    // ) -> Option<Vec<Packet>>;
    fn run(self) -> JoinHandle<()>;
}

pub struct Services {
    // services: HashMap<ServiceType, (Box<dyn Service + Sync + Send>, UnboundedSender<Intercom>)>,
    services: HashMap<ServiceType, (UnboundedSender<Intercom>, RsServiceInfo, JoinHandle<()>)>,
    // timers: HashMap<ServiceType, Timers>,
    /// used to distinguish between core services and peer services
    is_core_service: bool,
    /// usd by peer services
    core_tx: UnboundedSender<Intercom>,
}

impl Services {
    pub fn new(is_core_service: bool, core_tx: UnboundedSender<Intercom>) -> Services {
        Services {
            services: HashMap::new(),
            // timers: HashMap::new(),
            is_core_service,
            core_tx,
        }
    }

    pub async fn get_peer_services(
        core_tx: UnboundedSender<Intercom>,
        peer_tx: UnboundedSender<Intercom>,
    ) -> Services {
        let mut services = Services::new(false, core_tx.to_owned());

        // RTT
        create_service!(PEER: services, core_tx, peer_tx, Rtt, rtt::Rtt);

        // ServiceInfo
        create_service!(
            PEER: services,
            core_tx,
            peer_tx,
            ServiceInfo,
            service_info::ServiceInfo
        );

        // Heartbeat
        create_service!(
            PEER: services,
            core_tx,
            peer_tx,
            Heartbeat,
            heartbeat::Heartbeat
        );

        // Status is a core service now (it needs the own status), see below

        services
    }

    pub async fn get_core_services(
        dc: &Arc<DataCore>,
        core_tx: UnboundedSender<Intercom>,
        (gxs_id_db, gxs_shared_id): (GxsDatabase, Arc<GxsShared>),
        (gxs_forum_db, gxs_shared_forums): (GxsDatabase, Arc<GxsShared>),
        (gxs_channel_db, gxs_shared_channels): (GxsDatabase, Arc<GxsShared>),
        (gxs_posted_db, gxs_shared_posted): (GxsDatabase, Arc<GxsShared>),
        (gxs_trans_db, gxs_shared_trans): (GxsDatabase, Arc<GxsShared>),
        (gxs_circles_db, gxs_shared_circles): (GxsDatabase, Arc<GxsShared>),
        (gxs_wire_db, gxs_shared_wire): (GxsDatabase, Arc<GxsShared>),
    ) -> Services {
        let mut services = Services::new(true, core_tx.to_owned());

        // Discovery
        create_service!(CORE: services, dc, core_tx, Discovery, discovery::Discovery);

        // Turtle
        create_service!(CORE: services, dc, core_tx, Turtle, turtle::Turtle);

        // Global router (distant mail; the router itself runs in the turtle task)
        create_service!(CORE: services, dc, core_tx, GRouter, grouter::GRouterService);
        // GXS tunnels: run in the turtle service, listed so friends see the service
        create_service!(CORE: services, dc, core_tx, GxsTunnel, gxs_tunnel::GxsTunnelService);

        // BwCtrl
        create_service!(CORE: services, dc, core_tx, BwCtrl, bwctrl::BwCtrl);

        // IP ban lists shared with friends
        create_service!(CORE: services, dc, core_tx, BanList, banlist::BanListService);

        // Chat
        create_service!(CORE: services, dc, core_tx, Chat, chat::Chat);

        // Reputation
        create_service!(CORE: services, dc, core_tx, Reputation, reputation::Reputation);

        // Status (online / away / busy)
        create_service!(CORE: services, dc, core_tx, Status, status::Status);

        // Mail between friends
        create_service!(CORE: services, dc, core_tx, Mail, mail::MailService);

        // File sharing: friends' file lists and file transfer
        create_service!(CORE: services, dc, core_tx, FileDatabase, file_lists::FileLists);
        create_service!(CORE: services, dc, core_tx, FileTransfer, file_transfer::FileTransfer);

        // GXS

        // Gxs Id
        // create_service!(services, GxsId, gxs_id::GxsId | CORE, TX, TIMER);
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_id::GxsId::new(&dc, core_tx.clone(), rx, (gxs_id_db, gxs_shared_id)).await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // Gxs Forums
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_forums::GxsForums::new(&dc, core_tx.clone(), rx, (gxs_forum_db, gxs_shared_forums))
                .await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // Gxs Channels
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_channels::GxsChannels::new(&dc, core_tx.clone(), rx, (gxs_channel_db, gxs_shared_channels))
                .await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // Gxs Posted (boards)
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_posted::GxsPosted::new(&dc, core_tx.clone(), rx, (gxs_posted_db, gxs_shared_posted))
                .await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // GXS Mails (GxsTrans): distant mail stored and passed on by friends
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_trans::GxsTrans::new(&dc, core_tx.clone(), rx, (gxs_trans_db, gxs_shared_trans))
                .await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // circles: groups of identities (who may read restricted forums, channels, boards)
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_circles::GxsCircles::new(&dc, core_tx.clone(), rx, (gxs_circles_db, gxs_shared_circles))
                .await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // the wire: short posts ("pulses") of the people you follow, like Twitter
        let (tx, rx) = unbounded_channel();
        let s = Box::new(
            gxs_wire::GxsWire::new(&dc, core_tx.clone(), rx, (gxs_wire_db, gxs_shared_wire)).await,
        );
        let ty = s.get_id();
        let info = s.get_service_info();
        let handle = s.run();
        services.add_service(ty, tx, info, handle);

        // our identity keys and who may read circle-restricted groups, for all GXS services
        crate::gxs::circle_crypto::spawn_refresher(dc.to_owned());

        // plugins (separate programs, see plugins.rs): their services, then start them
        for (ty, tx, info, handle) in crate::plugins::core_services(&core_tx) {
            services.add_service(ty, tx, info, handle);
        }
        crate::plugins::start(dc.to_owned(), core_tx.clone());

        services
    }

    // pub fn add_service(
    //     &mut self,
    //     service: (
    //         Box<dyn Service + Sync + Send + 'static>,
    //         UnboundedSender<Intercom>,
    //     ),
    // ) {
    //     let id = service.0.get_id();
    //     // ensure that a timer entry is created
    //     self.timers.entry(id).or_insert(HashMap::new());

    //     self.services.insert(id, service);
    // }
    fn add_service(
        &mut self,
        ty: ServiceType,
        tx: UnboundedSender<Intercom>,
        info: RsServiceInfo,
        handle: JoinHandle<()>,
    ) {
        self.services.insert(ty, (tx, info, handle));
    }

    pub async fn handle_packet(&mut self, packet: Packet) {
        trace!("handle_packet {packet:?}");

        match &packet.header {
            Header::Service { service, .. } => match self.services.get_mut(&service) {
                Some((tx, _, _)) => {
                    let name = format!("{service:04X?}");
                    if tx.send(Intercom::Receive(packet)).is_err() {
                        log::error!("service {name} is not running anymore (crashed?), dropping packet");
                    }
                }

                None => {
                    if self.is_core_service {
                        warn!("core: unable to handle service {service:04X?}");
                    } else {
                        self.core_tx
                            .send(Intercom::Receive(packet))
                            .expect("failed to send to core");
                    }
                }
            },
            header => warn!("unable to handle non service header {header:X?}"),
        }
    }

    pub fn get_services(&self) -> Vec<ServiceType> {
        self.services.keys().map(|ty| ty.to_owned()).collect()
    }

    pub fn get_service_infos(&self) -> Vec<RsServiceInfo> {
        self.services
            .iter()
            .map(|(_id, (_, info, _))| info.to_owned())
            .collect()
    }
}

/// The per-connection services (heartbeat, rtt, service info, ...) end with their
/// connection. Dropping a JoinHandle does not stop a tokio task: before, they kept
/// running after every disconnect, polling their closed channel without end, and
/// rustyshare used more and more CPU the longer it ran.
impl Drop for Services {
    fn drop(&mut self) {
        for (_, (_, _, handle)) in self.services.drain() {
            handle.abort();
        }
    }
}
