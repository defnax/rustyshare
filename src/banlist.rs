//! IP filter / ban list, like RetroShare's `p3BanList` (libretroshare/src/services/p3banlist.cc).
//!
//! - your own black list: single IPs or /24, /16 ranges, with a comment
//! - a white list: those IPs are always accepted
//! - ban lists from friends (service 0x0101, every 10 minutes): RetroShare nodes send the
//!   IPs their DHT caught masquerading as other nodes. They are kept per friend for 24
//!   hours and used when "IPs from friends" is on (off by default, like RetroShare)
//! - automatic ranges: when at least N banned IPs are in the same /24, the whole /24 is
//!   banned (on by default, N = 2)
//!
//! Banned addresses are refused for incoming connections and not tried for outgoing
//! ones (`isAddressAccepted(…, RSBANLIST_CHECKING_FLAGS_BLACKLIST)` in pqissl).
//! IPv4 only, like RetroShare. Saved as rustyshare_banlist.json in the config folder.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use log::warn;
use serde::{Deserialize, Serialize};

// RSBANLIST_ORIGIN_* (level)
pub const ORIGIN_SELF: u32 = 1;
pub const ORIGIN_FRIEND: u32 = 2;
// RSBANLIST_REASON_*
pub const REASON_USER: u32 = 1;
pub const REASON_DHT: u32 = 2;
pub const REASON_AUTO_RANGE: u32 = 3;
// RSBANLIST_TYPE_*
pub const TYPE_BLACKLIST: u32 = 2;
pub const TYPE_WHITELIST: u32 = 3;

/// RSBANLIST_ENTRY_MAX_AGE: 24 hours
const ENTRY_MAX_AGE: u64 = 86400;
const SAVE_FILE: &str = "rustyshare_banlist.json";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

/// BanListPeer
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    /// the address with the masked part cleared (a.b.c.0 for a /24)
    pub ip: Ipv4Addr,
    /// 0 = single IP, 1 = /24, 2 = /16
    pub masked: u8,
    pub reason: u32,
    pub level: u32,
    /// when it was banned (unix time)
    pub ts: u64,
    #[serde(default)]
    pub comment: String,
    /// connections refused because of it (not saved)
    #[serde(skip)]
    pub attempts: u32,
}

/// the network part of an address for a mask (makeBitsRange())
pub fn range_of(ip: Ipv4Addr, masked: u8) -> Ipv4Addr {
    let o = ip.octets();
    match masked {
        1 => Ipv4Addr::new(o[0], o[1], o[2], 0),
        2 => Ipv4Addr::new(o[0], o[1], 0, 0),
        _ => ip,
    }
}

/// sockaddr_storage_isExternalNet()
pub fn is_external(ip: Ipv4Addr) -> bool {
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Source {
    pub last_update: u64,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BanList {
    /// IP_FILTERING_ENABLED
    pub enabled: bool,
    /// IP_FILTERING_AUTORANGE_IPS
    pub auto_range: bool,
    /// IP_FILTERING_AUTORANGE_IPS_LIMIT
    pub auto_range_limit: u32,
    /// IP_FILTERING_FRIEND_GATHERING_ENABLED
    pub from_friends: bool,
    /// your black list ranges (and the automatic ones, reason AUTO_RANGE)
    pub ranges: Vec<Entry>,
    pub whitelist: Vec<Entry>,
    /// ban lists per friend (SSL id)
    pub sources: HashMap<String, Source>,
    /// condensed from the sources (mBanSet)
    #[serde(skip)]
    pub set: Vec<Entry>,
    #[serde(skip)]
    file: PathBuf,
}

impl Default for BanList {
    fn default() -> Self {
        // p3BanList constructor
        BanList {
            enabled: true,
            auto_range: true,
            auto_range_limit: 2,
            from_friends: false,
            ranges: vec![],
            whitelist: vec![],
            sources: HashMap::new(),
            set: vec![],
            file: PathBuf::new(),
        }
    }
}

static STORE: OnceLock<Mutex<BanList>> = OnceLock::new();

pub fn load(config_dir: PathBuf) {
    let file = config_dir.join(SAVE_FILE);
    let mut b: BanList = std::fs::read(&file)
        .ok()
        .and_then(|d| serde_json::from_slice(&d).map_err(|e| warn!("[banlist] can't read {SAVE_FILE}: {e}")).ok())
        .unwrap_or_default();
    b.file = file;
    b.condense();
    let _ = STORE.set(Mutex::new(b));
}

pub fn store() -> Option<std::sync::MutexGuard<'static, BanList>> {
    STORE.get().map(|m| m.lock().expect("lock poisoned"))
}

/// p3BanList::isAddressAccepted(addr, RSBANLIST_CHECKING_FLAGS_BLACKLIST)
pub fn accepted(addr: &SocketAddr) -> bool {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => ip,
            None => return true, // IPv6 not handled, like RetroShare
        },
    };
    if ip.is_loopback() {
        return true;
    }
    match store() {
        Some(mut b) => b.accept(ip),
        None => true,
    }
}

impl BanList {
    pub fn save(&self) {
        if self.file.as_os_str().is_empty() {
            return;
        }
        match serde_json::to_vec_pretty(self) {
            Ok(data) => {
                let tmp = self.file.with_extension("tmp");
                if let Err(e) = std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &self.file)) {
                    warn!("[banlist] can't save: {e}");
                }
            }
            Err(e) => warn!("[banlist] can't save: {e}"),
        }
    }

    fn whitelisted(&self, ip: Ipv4Addr) -> bool {
        (0..=2).any(|m| self.whitelist.iter().any(|e| e.masked == m && e.ip == range_of(ip, m)))
    }

    /// acceptedBanSet_locked()
    pub fn set_entry_active(&self, e: &Entry) -> bool {
        if e.level > ORIGIN_SELF && self.from_friends {
            return true;
        }
        match e.reason {
            REASON_USER => true,
            REASON_DHT => false, // no DHT in rustyshare (mIPDHTGatheringEnabled)
            _ => false,
        }
    }

    /// acceptedBanRanges_locked()
    pub fn range_active(&self, e: &Entry) -> bool {
        match e.reason {
            REASON_USER => true,
            REASON_AUTO_RANGE => self.auto_range,
            _ => false,
        }
    }

    fn accept(&mut self, ip: Ipv4Addr) -> bool {
        if !self.enabled {
            return true;
        }
        if self.whitelisted(ip) {
            return true;
        }
        for m in [2u8, 1, 0] {
            let r = range_of(ip, m);
            let active = self.ranges.iter().position(|e| e.masked == m && e.ip == r && (e.reason == REASON_USER || (e.reason == REASON_AUTO_RANGE && self.auto_range)));
            if let Some(i) = active {
                self.ranges[i].attempts += 1;
                return false;
            }
        }
        if let Some(i) = self.set.iter().position(|e| e.ip == ip) {
            if self.set_entry_active(&self.set[i]) {
                self.set[i].attempts += 1;
                return false;
            }
        }
        true
    }

    /// addIpRange(): `list` = TYPE_BLACKLIST or TYPE_WHITELIST
    pub fn add_range(&mut self, ip: Ipv4Addr, masked: u8, list: u32, comment: &str) -> Result<(), String> {
        if masked > 2 {
            return Err("the mask must be /32, /24 or /16".into());
        }
        let base = range_of(ip, masked);
        let entry = Entry {
            ip: base,
            masked,
            reason: REASON_USER,
            level: ORIGIN_SELF,
            ts: now(),
            comment: comment.trim().to_owned(),
            attempts: 0,
        };
        let l = match list {
            TYPE_BLACKLIST => &mut self.ranges,
            TYPE_WHITELIST => &mut self.whitelist,
            _ => return Err("unknown list".into()),
        };
        // ranges inside the new one go (and the same range, replaced)
        l.retain(|e| !(e.masked <= masked && range_of(e.ip, masked) == base));
        l.push(entry);
        self.condense();
        self.save();
        Ok(())
    }

    /// removeIpRange()
    pub fn remove_range(&mut self, ip: Ipv4Addr, masked: u8, list: u32) -> bool {
        let base = range_of(ip, masked);
        let l = match list {
            TYPE_BLACKLIST => &mut self.ranges,
            TYPE_WHITELIST => &mut self.whitelist,
            _ => return false,
        };
        let before = l.len();
        l.retain(|e| !(e.masked == masked && e.ip == base));
        let changed = l.len() != before;
        if changed {
            self.condense();
            self.save();
        }
        changed
    }

    /// recvBanItem() / addBanEntry(): a friend's list replaces nothing, entries are added
    /// or updated; only external addresses
    pub fn add_from_friend(&mut self, peer: &str, entries: Vec<Entry>) -> bool {
        let t = now();
        let mut updated = false;
        let source = self.sources.entry(peer.to_owned()).or_insert_with(|| {
            updated = true;
            Source { last_update: t, entries: vec![] }
        });
        for e in entries {
            if !is_external(e.ip) {
                continue;
            }
            match source.entries.iter_mut().find(|x| x.ip == e.ip) {
                None => {
                    source.entries.push(Entry { masked: 0, ..e });
                    source.last_update = t;
                    updated = true;
                }
                Some(x) => {
                    if x.reason != e.reason || x.level != e.level || x.ts < e.ts {
                        x.reason = e.reason;
                        x.level = e.level;
                        x.ts = e.ts;
                        source.last_update = t;
                        updated = true;
                    }
                }
            }
        }
        if updated {
            self.condense();
            self.save();
        }
        updated
    }

    /// condenseBanSources_locked() and autoFigureOutBanRanges()
    pub fn condense(&mut self) {
        let t = now();
        let mut set: HashMap<Ipv4Addr, Entry> = HashMap::new();
        // old lists and entries are dropped
        self.sources.retain(|_, s| t.saturating_sub(s.last_update) <= ENTRY_MAX_AGE);
        for s in self.sources.values_mut() {
            s.entries.retain(|e| t.saturating_sub(e.ts) <= ENTRY_MAX_AGE);
        }
        for s in self.sources.values() {
            for e in &s.entries {
                // from a friend: one level further away
                let level = e.level + 1;
                if self.whitelisted(e.ip) {
                    continue;
                }
                match set.get_mut(&e.ip) {
                    Some(x) if level == x.level => {
                        x.reason |= e.reason;
                        x.ts = x.ts.max(e.ts);
                    }
                    Some(x) if level >= x.level => {}
                    _ => {
                        set.insert(e.ip, Entry { level, masked: 0, ..e.clone() });
                    }
                }
            }
        }
        let attempts: HashMap<Ipv4Addr, u32> = self.set.iter().map(|e| (e.ip, e.attempts)).collect();
        self.set = set
            .into_values()
            .map(|mut e| {
                e.attempts = *attempts.get(&e.ip).unwrap_or(&0);
                e
            })
            .collect();
        self.set.sort_by_key(|e| e.ip);

        // automatic /24 ranges
        self.ranges.retain(|e| e.reason != REASON_AUTO_RANGE);
        if self.auto_range {
            let mut count: HashMap<Ipv4Addr, u32> = HashMap::new();
            for e in &self.set {
                *count.entry(range_of(e.ip, 1)).or_default() += 1;
            }
            for (range, n) in count {
                if n >= self.auto_range_limit.max(1)
                    && !self.ranges.iter().any(|e| e.masked == 1 && e.ip == range && e.reason == REASON_USER)
                {
                    self.ranges.push(Entry {
                        ip: range,
                        masked: 1,
                        reason: REASON_AUTO_RANGE,
                        level: ORIGIN_SELF,
                        ts: t,
                        comment: String::new(),
                        attempts: n,
                    });
                }
            }
        }
    }

    /// getBannedIps(): active set entries not covered by an active range, and the active ranges
    pub fn banned(&self) -> Vec<Entry> {
        let mut out = vec![];
        for e in &self.set {
            if !self.set_entry_active(e) {
                continue;
            }
            let covered = (1..=2).any(|m| self.ranges.iter().any(|r| r.masked == m && r.ip == range_of(e.ip, m) && self.range_active(r)));
            if !covered {
                out.push(e.clone());
            }
        }
        out.extend(self.ranges.iter().filter(|r| self.range_active(r)).cloned());
        out
    }
}

// --- wire format (RsBanListItem, service 0x0101, sub type 0x03) ---------------------------

/// TLV_TYPE_BAN_LIST
const TLV_BAN_LIST: u16 = 0x1091;
/// TLV_TYPE_BAN_ENTRY
const TLV_BAN_ENTRY: u16 = 0x1092;
/// TLV_TYPE_ADDRESS, TLV_TYPE_IPV4
const TLV_ADDRESS: u16 = 0x1072;
const TLV_IPV4: u16 = 0x0085;
const TLV_STR_COMMENT: u16 = 0x0055;

fn tlv(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut out = ty.to_be_bytes().to_vec();
    out.extend(((body.len() + 6) as u32).to_be_bytes());
    out.extend(body);
    out
}

/// RsTlvIpAddress for IPv4: like SetTlvIpAddrPortV4() the address and the port are
/// written in host order of the network order value (bytes reversed on the wire)
fn addr_tlv(ip: Ipv4Addr) -> Vec<u8> {
    let mut v = ip.octets();
    v.reverse();
    let mut inner = v.to_vec();
    inner.extend([0u8, 0]);
    tlv(TLV_ADDRESS, &tlv(TLV_IPV4, &inner))
}

fn parse_addr(b: &[u8]) -> Option<Ipv4Addr> {
    // TLV_TYPE_ADDRESS (an empty one has no inner TLV)
    let len = u32::from_be_bytes(b.get(2..6)?.try_into().ok()?) as usize;
    if len < 6 + 6 + 6 || u16::from_be_bytes(b.get(6..8)?.try_into().ok()?) != TLV_IPV4 {
        return None;
    }
    let mut o: [u8; 4] = b.get(12..16)?.try_into().ok()?;
    o.reverse();
    Some(Ipv4Addr::from(o))
}

/// the body of an RsBanListItem with these entries
pub fn item_body(entries: &[Entry]) -> Vec<u8> {
    let t = now();
    let mut list = vec![];
    for e in entries {
        let mut b = addr_tlv(e.ip);
        b.extend(e.level.to_be_bytes());
        b.extend(e.reason.to_be_bytes());
        b.extend((t.saturating_sub(e.ts) as u32).to_be_bytes());
        b.push(0); // masked_bytes: sendBanSet() sends single IPs
        b.extend(tlv(TLV_STR_COMMENT, b"")); // comments are not sent
        list.extend(tlv(TLV_BAN_ENTRY, &b));
    }
    tlv(TLV_BAN_LIST, &list)
}

/// the entries of an RsBanListItem body
pub fn parse_item_body(body: &[u8]) -> Vec<Entry> {
    let mut out = vec![];
    let Some(len) = body.get(2..6).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes) else { return out };
    if body.get(..2) != Some(&TLV_BAN_LIST.to_be_bytes()[..]) || (len as usize) > body.len() {
        return out;
    }
    let list = &body[6..len as usize];
    let t = now();
    let mut pos = 0;
    while pos + 6 <= list.len() {
        let ty = u16::from_be_bytes([list[pos], list[pos + 1]]);
        let l = u32::from_be_bytes([list[pos + 2], list[pos + 3], list[pos + 4], list[pos + 5]]) as usize;
        if l < 6 || pos + l > list.len() {
            break;
        }
        if ty == TLV_BAN_ENTRY {
            let e = &list[pos + 6..pos + l];
            let parsed = (|| {
                let alen = u32::from_be_bytes(e.get(2..6)?.try_into().ok()?) as usize;
                let ip = parse_addr(e.get(..alen)?)?;
                let u32_at = |p: usize| e.get(p..p + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                let level = u32_at(alen)?;
                let reason = u32_at(alen + 4)?;
                let age = u32_at(alen + 8)? as u64;
                let masked = *e.get(alen + 12)?;
                Some(Entry { ip, masked, reason, level, ts: t.saturating_sub(age), comment: String::new(), attempts: 0 })
            })();
            if let Some(entry) = parsed {
                out.push(entry);
            }
        }
        pos += l;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let e = Entry { ip: Ipv4Addr::new(81, 2, 3, 4), masked: 0, reason: REASON_DHT, level: 1, ts: now() - 100, comment: String::new(), attempts: 0 };
        let body = item_body(&[e.clone()]);
        let back = parse_item_body(&body);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].ip, e.ip);
        assert_eq!(back[0].reason, REASON_DHT);
        assert!(back[0].ts.abs_diff(e.ts) <= 1);
    }

    #[test]
    fn ranges() {
        let mut b = BanList::default();
        b.add_range(Ipv4Addr::new(5, 6, 7, 8), 1, TYPE_BLACKLIST, "x").unwrap();
        assert!(!b.accept(Ipv4Addr::new(5, 6, 7, 99)));
        assert!(b.accept(Ipv4Addr::new(5, 6, 8, 1)));
        b.add_range(Ipv4Addr::new(5, 6, 7, 99), 0, TYPE_WHITELIST, "").unwrap();
        assert!(b.accept(Ipv4Addr::new(5, 6, 7, 99)));
        assert!(b.remove_range(Ipv4Addr::new(5, 6, 7, 0), 1, TYPE_BLACKLIST));
        assert!(b.accept(Ipv4Addr::new(5, 6, 7, 1)));
    }

    #[test]
    fn auto_range() {
        let mut b = BanList::default();
        let e = |d| Entry { ip: Ipv4Addr::new(9, 9, 9, d), masked: 0, reason: REASON_DHT, level: 1, ts: now(), comment: String::new(), attempts: 0 };
        b.add_from_friend("aa", vec![e(1), e(2)]);
        // friends' IPs themselves are off by default, the /24 made of them is on
        assert!(!b.accept(Ipv4Addr::new(9, 9, 9, 200)));
        b.auto_range = false;
        b.condense();
        assert!(b.accept(Ipv4Addr::new(9, 9, 9, 1)));
        b.from_friends = true;
        assert!(!b.accept(Ipv4Addr::new(9, 9, 9, 1)));
    }
}
