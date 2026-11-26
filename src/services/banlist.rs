//! Ban list service (0x0101, "banlist"), like libretroshare's p3BanList: receives the
//! ban lists of friends (`RsBanListItem`, sub type 0x03) and sends ours every 10
//! minutes. Like RetroShare only our own entries are sent (the IPs our DHT caught,
//! none in rustyshare, which has no DHT), never your manual ranges or comments.
//! The lists themselves are in `banlist.rs`.

use std::sync::Arc;

use async_trait::async_trait;
use log::{debug, trace};
use retroshare_compat::services::{service_info::RsServiceInfo, ServiceType};
use tokio::{
    select,
    sync::mpsc::{UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
    time::{interval, Duration},
};

use crate::{
    banlist,
    low_level_parsing::{headers::ServiceHeader, Packet},
    model::{intercom::Intercom, DataCore},
    services::Service,
};

/// RS_PKT_SUBTYPE_BANLIST_ITEM
const SUBTYPE_ITEM: u8 = 0x03;
/// RSBANLIST_SEND_PERIOD
const SEND_PERIOD: Duration = Duration::from_secs(600);

pub struct BanListService {
    rx: UnboundedReceiver<Intercom>,
    core: Arc<DataCore>,
    core_tx: UnboundedSender<Intercom>,
}

impl BanListService {
    pub async fn new(core: &Arc<DataCore>, core_tx: UnboundedSender<Intercom>, rx: UnboundedReceiver<Intercom>) -> Self {
        BanListService { rx, core: core.to_owned(), core_tx }
    }

    /// p3BanList::recvBanItem()
    fn handle_incoming(&mut self, packet: Packet) {
        let header: ServiceHeader = packet.header.to_owned().into();
        if header.sub_type != SUBTYPE_ITEM {
            return trace!("[banlist] ignoring sub type {:#04x}", header.sub_type);
        }
        let entries = banlist::parse_item_body(&packet.payload);
        debug!("[banlist] {} entries from {}", entries.len(), packet.peer_id);
        if let Some(mut b) = banlist::store() {
            b.add_from_friend(&packet.peer_id.to_string(), entries);
        }
    }

    /// p3BanList::sendBanLists() / sendBanSet(): our own entries (level < friend)
    async fn send_lists(&self) {
        let own: Vec<banlist::Entry> = match banlist::store() {
            Some(mut b) => {
                b.condense(); // entries older than a day go
                b.set.iter().filter(|e| e.level < banlist::ORIGIN_FRIEND).cloned().collect()
            }
            None => return,
        };
        let payload = banlist::item_body(&own);
        let peers: Vec<_> = self.core.get_connected_peers().lock().await.0.keys().cloned().collect();
        for peer in peers {
            let header = ServiceHeader::new(ServiceType::BanList, SUBTYPE_ITEM, &payload);
            let _ = self.core_tx.send(Intercom::Send(Packet::new(header.into(), payload.clone(), peer)));
        }
    }
}

#[async_trait]
impl Service for BanListService {
    fn get_id(&self) -> ServiceType {
        ServiceType::BanList
    }

    fn get_service_info(&self) -> RsServiceInfo {
        RsServiceInfo::new(self.get_id().into(), "banlist")
    }

    fn run(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut timer = interval(SEND_PERIOD);
            timer.tick().await; // not right at start, friends connect first
            loop {
                select! {
                    msg = self.rx.recv() => match msg {
                        Some(Intercom::Receive(packet)) => self.handle_incoming(packet),
                        Some(msg) => trace!("[banlist] unexpected message: {msg:?}"),
                        None => break,
                    },
                    _ = timer.tick() => self.send_lists().await,
                }
            }
        })
    }
}
