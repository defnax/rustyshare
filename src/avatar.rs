//! Node avatars: the picture of your node (profile) your friends see in their friend
//! list and chats, like libretroshare's p3ChatService (separate from identity avatars):
//!
//! - `RsChatAvatarItem` (chat sub type 0x03): the picture (u32 length + bytes, at most
//!   32767 bytes, MAX_AVATAR_JPEG_SIZE)
//! - `RsChatAvatarInfoItem` (0x1E): the time our avatar was set; sent when a friend
//!   connects and to all friends when it changes. A friend with an older copy asks for it
//! - a chat message with `RS_CHAT_FLAG_REQUESTS_AVATAR` asks for the picture; a friend
//!   without an avatar from us asks when it connects
//!
//! Own and friends' pictures are kept in `config/rustyshare_avatars.json`.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use log::warn;
use retroshare_compat::{
    basics::PeerId,
    serde::to_retroshare_wire,
    services::{
        chat::{ChatLobbyFlags, ChatMsgItem},
        ServiceType,
    },
};
use serde::{Deserialize, Serialize};

use crate::low_level_parsing::{headers::ServiceHeader, Packet};

/// RS_PKT_SUBTYPE_CHAT_AVATAR
pub const SUBTYPE_AVATAR: u8 = 0x03;
/// RS_PKT_SUBTYPE_CHAT_AVATAR_INFO
pub const SUBTYPE_AVATAR_INFO: u8 = 0x1E;
/// MAX_AVATAR_JPEG_SIZE
pub const MAX_SIZE: usize = 32767;
const SAVE_FILE: &str = "rustyshare_avatars.json";

fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or_default()
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Pic {
    /// own: when it was set; friends': when we got it (AvatarInfo::_timestamp)
    pub ts: u32,
    /// base64
    data: String,
}

impl Pic {
    pub fn bytes(&self) -> Vec<u8> {
        base64::decode(&self.data).unwrap_or_default()
    }
}

#[derive(Serialize, Deserialize, Default)]
pub struct Avatars {
    own: Option<Pic>,
    /// by SSL id (hex)
    peers: HashMap<String, Pic>,
    #[serde(skip)]
    file: PathBuf,
}

impl Avatars {
    fn save(&self) {
        match serde_json::to_vec(self) {
            Ok(data) => {
                if let Err(err) = std::fs::write(&self.file, data) {
                    warn!("[avatar] can't save {}: {err}", self.file.display());
                }
            }
            Err(err) => warn!("[avatar] can't save: {err}"),
        }
    }

    pub fn own(&self) -> Option<&Pic> {
        self.own.as_ref()
    }

    /// p3ChatService::setOwnNodeAvatarData(); empty removes it. The new time stamp.
    pub fn set_own(&mut self, data: &[u8]) -> Result<u32, String> {
        if data.len() > MAX_SIZE {
            return Err(format!("the picture is too big (at most {} kB)", MAX_SIZE / 1024));
        }
        let ts = now();
        self.own = (!data.is_empty()).then(|| Pic { ts, data: base64::encode(data) });
        self.save();
        Ok(ts)
    }

    pub fn peer(&self, ssl_id: &str) -> Option<&Pic> {
        self.peers.get(ssl_id)
    }

    /// p3ChatService::receiveAvatarJpegData()
    pub fn set_peer(&mut self, ssl_id: &str, data: &[u8]) {
        if data.is_empty() || data.len() > MAX_SIZE {
            return;
        }
        self.peers.insert(ssl_id.to_owned(), Pic { ts: now(), data: base64::encode(data) });
        self.save();
    }

    /// (ssl id, time) of the friends' avatars we have
    pub fn versions(&self) -> HashMap<String, u32> {
        self.peers.iter().map(|(k, v)| (k.to_owned(), v.ts)).collect()
    }
}

static STORE: OnceLock<Mutex<Avatars>> = OnceLock::new();

pub fn load(config_dir: PathBuf) {
    let file = config_dir.join(SAVE_FILE);
    let mut a: Avatars = std::fs::read(&file)
        .ok()
        .and_then(|d| serde_json::from_slice(&d).map_err(|e| warn!("[avatar] can't read {SAVE_FILE}: {e}")).ok())
        .unwrap_or_default();
    a.file = file;
    let _ = STORE.set(Mutex::new(a));
}

pub fn store() -> Option<std::sync::MutexGuard<'static, Avatars>> {
    STORE.get().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
}

// --- packets -----------------------------------------------------------------------------

fn packet(sub_type: u8, payload: Vec<u8>, peer: Option<Arc<PeerId>>) -> Packet {
    let header = ServiceHeader::new(ServiceType::Chat, sub_type, &payload);
    match peer {
        Some(peer) => Packet::new(header.into(), payload, peer),
        // the core sends packets without location to all connected friends
        None => Packet::new_without_location(header.into(), payload),
    }
}

/// RsChatAvatarItem with our picture
pub fn avatar_packet(peer: Arc<PeerId>, data: &[u8]) -> Packet {
    let mut payload = (data.len() as u32).to_be_bytes().to_vec();
    payload.extend(data);
    packet(SUBTYPE_AVATAR, payload, Some(peer))
}

/// the picture of a RsChatAvatarItem
pub fn parse_avatar(payload: &[u8]) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(payload.get(..4)?.try_into().ok()?) as usize;
    payload.get(4..4 + len).map(|d| d.to_vec())
}

/// RsChatAvatarInfoItem: when our avatar was set (to one friend, or None: all)
pub fn info_packet(peer: Option<Arc<PeerId>>, ts: u32) -> Packet {
    packet(SUBTYPE_AVATAR_INFO, ts.to_be_bytes().to_vec(), peer)
}

pub fn parse_info(payload: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(payload.get(..4)?.try_into().ok()?))
}

/// p3ChatService::sendAvatarRequest(): an empty private chat message asking for it
pub fn request_packet(peer: Arc<PeerId>) -> Packet {
    let item = ChatMsgItem {
        chat_flags: ChatLobbyFlags::PRIVATE | ChatLobbyFlags::REQUESTS_AVATAR,
        send_time: now(),
        message: "".into(),
        recv_time: 0,
    };
    packet(0x01, to_retroshare_wire(&item), Some(peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avatar_item() {
        let pic = vec![0xff, 0xd8, 1, 2, 3];
        let p = avatar_packet(Arc::new(PeerId::default()), &pic);
        assert_eq!(parse_avatar(&p.payload).unwrap(), pic);
        assert_eq!(parse_info(&info_packet(None, 1234).payload), Some(1234));
    }
}
