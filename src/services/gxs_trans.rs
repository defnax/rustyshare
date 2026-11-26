//! GXS Mails (`p3GxsTrans`, service 0x0230, "GXS Mails"): distant mail that friends
//! store and pass on, so it reaches an identity that is offline when it is sent.
//! RetroShare sends every distant mail both through the global router and through
//! GXS Mails (`p3MsgService::locked_sendDistantMsgItem()`); the first one to arrive
//! counts, and the receipt of either path takes the mail out of the outbox.
//!
//! How it works (libretroshare/src/gxstrans):
//! - every node subscribes to the "Mail" distribution groups (the one with the
//!   biggest id is the preferred one, used for sending; groups without posts for 16
//!   days are left); messages are kept 15 days
//! - a mail is a GXS message signed by the sender's identity (`RsGxsTransMailItem`):
//!   u64 mail id, u8 crypto type (2 = RSA), 16 byte recipient hint (recipient id OR
//!   random bits), u32 length + payload
//! - payload, encrypted for the recipient like the global router does
//!   (`GxsSecurity::encrypt`): u16 client service (2 = mail) | a "presigned receipt",
//!   an `RsNxsMsg` already signed by the sender | the serialised `RsMsgItem`
//! - the recipient puts the receipt into the group (as if it had received it), it
//!   travels back to the sender like any message, and everyone can delete the mail
//!
//! The GXS sync itself (groups, messages) is the generic backend, like forums. A
//! separate task checks the messages: author signatures (only checked messages are
//! passed on to friends), mails for us, receipts for our mails, cleanup.

use std::{
    collections::{HashMap, HashSet},
    panic::AssertUnwindSafe,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use futures::FutureExt;
use log::{debug, info, trace, warn};
use retroshare_compat::{
    basics::{GxsGroupId, GxsId},
    gxs::sqlite::{
        database::{GxsDatabase, StoredMsg},
        types::SubscribeFlags,
    },
    services::{service_info::RsServiceInfo, ServiceType, SERVICE_GXS_TRANS},
};
use serde::{Deserialize, Serialize};
use tokio::{
    select,
    sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
};

use crate::{
    gxs::{
        gxs_backend::{GxsBackend, GxsShared},
        nxs::NxsTransactionController,
    },
    low_level_parsing::Packet,
    model::{intercom::Intercom, DataCore},
    services::Service,
};

/// GxsTransItemsSubtypes
const SUBTYPE_MAIL: u8 = 0x01;
const SUBTYPE_RECEIPT: u8 = 0x02;
/// RS_PKT_SUBTYPE_NXS_MSG_ITEM
const SUBTYPE_NXS_MSG: u8 = 0x20;
/// RsGxsTransEncryptionMode
const CRYPTO_CLEAR: u8 = 1;
const CRYPTO_RSA: u8 = 2;
/// GxsTransSubServices::P3_MSG_SERVICE
const CLIENT_MAIL: u16 = 0x0002;

/// GXS_STORAGE_PERIOD / GXS_SYNC_PERIOD: 15 days
const STORAGE_PERIOD: u64 = 15 * 86400;
/// UNUSED_GROUP_UNSUBSCRIBE_INTERVAL: 16 days
const UNUSED_GROUP: u64 = 16 * 86400;
/// RsGxsTransMailItem::MAX_SIZE
const MAX_MAIL_SIZE: usize = 10 * 8 * 1024 * 1024;
/// how often the messages are checked
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// a new node waits this long for friends' groups before it makes its own
const CREATE_GROUP_AFTER: u64 = 5 * 60;

const SAVE_FILE: &str = "rustyshare_gxstrans.json";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

fn parse_group_id(id: &str) -> Option<GxsGroupId> {
    match hex::decode(id.trim()) {
        Ok(bytes) if bytes.len() == 16 => Some(GxsGroupId::from(bytes)),
        _ => None,
    }
}

fn parse_gxs_id(id: &str) -> Option<GxsId> {
    match hex::decode(id.trim()) {
        Ok(b) if b.len() == 16 => Some(b.into()),
        _ => None,
    }
}

/// our identities (hex)
async fn own_identity_ids(core: &DataCore) -> HashSet<String> {
    core.get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .into_iter()
        .filter(|g| g.subscribe_flags.contains(SubscribeFlags::ADMIN))
        .map(|g| g.group_id.to_string())
        .collect()
}

// --- commands from the mail service -------------------------------------------------

pub enum GxsTransCmd {
    /// p3GxsTrans::sendData(): `data` is the serialised RsMsgItem
    SendMail { from: GxsId, to: GxsId, data: Vec<u8>, mail_id: u32, mail_sub: u32 },
    /// the mail was taken out of the outbox (all its copies when `mail_sub` is None)
    CancelMail { mail_id: u32, mail_sub: Option<u32> },
}

static CMD: OnceLock<UnboundedSender<GxsTransCmd>> = OnceLock::new();

pub fn command(cmd: GxsTransCmd) -> bool {
    CMD.get().map(|tx| tx.send(cmd).is_ok()).unwrap_or(false)
}

// --- the service (GXS sync through the generic backend) -----------------------------

pub struct GxsTrans {
    rx: UnboundedReceiver<Intercom>,
    backend: GxsBackend<SERVICE_GXS_TRANS>,
}

impl GxsTrans {
    pub async fn new(
        core: &Arc<DataCore>,
        _core_tx: UnboundedSender<Intercom>,
        rx: UnboundedReceiver<Intercom>,
        (db, shared): (GxsDatabase, Arc<GxsShared>),
    ) -> Self {
        let nxs = NxsTransactionController::new(shared.to_owned());
        let backend = GxsBackend::new(core.to_owned(), db, nxs, shared.to_owned());

        // the mail part runs in its own task: it asks the backend for groups and
        // messages, which only works while the backend loop below keeps running
        let (tx, cmd_rx) = unbounded_channel();
        let _ = CMD.set(tx);
        let worker = Worker::new(core.to_owned(), cmd_rx).await;
        tokio::spawn(worker.run());

        GxsTrans { rx, backend }
    }
}

#[async_trait]
impl Service for GxsTrans {
    fn get_id(&self) -> ServiceType {
        ServiceType::GxsTrans
    }

    fn get_service_info(&self) -> RsServiceInfo {
        // p3GxsTrans::getServiceInfo(): "GXS Mails", version 0.1, min 0.1 (RetroShare
        // compares name and versions before it enables a service for a friend)
        let mut info = RsServiceInfo::new(self.get_id().into(), "GXS Mails");
        info.m_version_major = 0;
        info.m_version_minor = 1;
        info.m_min_version_major = 0;
        info.m_min_version_minor = 1;
        info
    }

    fn run(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                select! {
                    msg = self.rx.recv() => {
                        if let Some(msg) = msg {
                            trace!("handling msg {msg:?}");
                            match msg {
                                Intercom::Receive(packet) => {
                                    if let Err(err) = AssertUnwindSafe(self.backend.handle_packet(packet)).catch_unwind().await {
                                        log::error!("[gxs_trans] handling a packet panicked: {}, service keeps running", crate::log_internal::panic_text(err.as_ref()));
                                    }
                                }
                                _ => warn!("unexpected message: {msg:?}"),
                            }
                        } else {
                            break;
                        }
                    }
                    res = AssertUnwindSafe(self.backend.run()).catch_unwind() => {
                        match res {
                            Ok(()) => {
                                log::error!("gxs backend stopped");
                                panic!();
                            }
                            Err(err) => log::error!("[gxs_trans] gxs backend panicked: {}, service keeps running", crate::log_internal::panic_text(err.as_ref())),
                        }
                    }
                }
            }
        })
    }
}

// --- items ----------------------------------------------------------------------------

/// RsItem header + body
fn item(sub_type: u8, body: &[u8]) -> Vec<u8> {
    let svc = SERVICE_GXS_TRANS.to_be_bytes();
    let mut out = vec![0x02, svc[0], svc[1], sub_type];
    out.extend(((body.len() + 8) as u32).to_be_bytes());
    out.extend(body);
    out
}

fn tlv(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut out = ty.to_be_bytes().to_vec();
    out.extend(((body.len() + 6) as u32).to_be_bytes());
    out.extend(body);
    out
}

fn be_u32(b: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(pos..pos + 4)?.try_into().ok()?))
}

fn be_u64(b: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(pos..pos + 8)?.try_into().ok()?))
}

/// RsGxsTransMailItem
struct MailItem {
    mail_id: u64,
    crypto: u8,
    hint: [u8; 16],
    payload: Vec<u8>,
}

impl MailItem {
    fn body(&self) -> Vec<u8> {
        let mut b = self.mail_id.to_be_bytes().to_vec();
        b.push(self.crypto);
        b.extend(self.hint);
        b.extend((self.payload.len() as u32).to_be_bytes());
        b.extend(&self.payload);
        b
    }

    fn parse(data: &[u8]) -> Option<MailItem> {
        if data.get(..4)? != &[0x02, 0x02, 0x30, SUBTYPE_MAIL][..] {
            return None;
        }
        let mail_id = be_u64(data, 8)?;
        let crypto = *data.get(16)?;
        let hint: [u8; 16] = data.get(17..33)?.try_into().ok()?;
        let len = be_u32(data, 33)? as usize;
        if len > MAX_MAIL_SIZE {
            return None;
        }
        let payload = data.get(37..37 + len)?.to_vec();
        Some(MailItem { mail_id, crypto, hint, payload })
    }

    /// RsGxsTransMailItem::maybeRecipient(): every bit of the id is set in the hint
    fn maybe_for(&self, id: &[u8; 16]) -> bool {
        id.iter().zip(self.hint.iter()).all(|(i, h)| i & !h == 0)
    }
}

/// RsGxsTransPresignedReceipt: the mail id
fn parse_receipt(data: &[u8]) -> Option<u64> {
    if data.get(..4)? != &[0x02, 0x02, 0x30, SUBTYPE_RECEIPT][..] {
        return None;
    }
    be_u64(data, 8)
}

/// RsNxsMsg (service 0x0230): u32 transaction, u8 pos, msg id, group id,
/// TLV(0x0230) data, TLV(0x0230) meta
fn nxs_msg(msg_id: &[u8; 20], group_id: &[u8], data: &[u8], meta: &[u8]) -> Vec<u8> {
    let mut b = 0u32.to_be_bytes().to_vec();
    b.push(0);
    b.extend(msg_id);
    b.extend(group_id);
    b.extend(tlv(SERVICE_GXS_TRANS, data));
    b.extend(tlv(SERVICE_GXS_TRANS, meta));
    item(SUBTYPE_NXS_MSG, &b)
}

/// the RsNxsMsg at the start of `b`: (its length, msg id, data, meta)
fn parse_nxs_msg(b: &[u8]) -> Option<(usize, [u8; 20], Vec<u8>, Vec<u8>)> {
    if b.get(..4)? != &[0x02, 0x02, 0x30, SUBTYPE_NXS_MSG][..] {
        return None;
    }
    let size = be_u32(b, 4)? as usize;
    let it = b.get(..size)?;
    let msg_id: [u8; 20] = it.get(13..33)?.try_into().ok()?;
    let mut pos = 33 + 16;
    let mut take = || -> Option<Vec<u8>> {
        let len = be_u32(it, pos + 2)? as usize;
        if len < 6 {
            return None;
        }
        let v = it.get(pos + 6..pos + len)?.to_vec();
        pos += len;
        Some(v)
    };
    let data = take()?;
    let meta = take()?;
    Some((size, msg_id, data, meta))
}

// --- the mail part ----------------------------------------------------------------------

/// one mail we send (OutgoingRecord)
#[derive(Clone, Serialize, Deserialize)]
struct Outgoing {
    trans_id: u64,
    mail_id: u32,
    mail_sub: u32,
    from: String,
    to: String,
    #[serde(with = "hex")]
    data: Vec<u8>,
    /// 0 = waiting to be published, 1 = published, waiting for the receipt
    status: u8,
    group_id: String,
    created: u64,
    sent: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    outgoing: Vec<Outgoing>,
    /// messages already looked at (mails for others, mails we got), with the time
    seen: HashMap<String, u64>,
}

struct Worker {
    core: Arc<DataCore>,
    cmd_rx: UnboundedReceiver<GxsTransCmd>,
    outgoing: Vec<Outgoing>,
    seen: HashMap<String, u64>,
    save_file: PathBuf,
    started: u64,
    changed: bool,
    /// identities we waited for (author keys), first time asked
    waiting_keys: HashMap<String, u64>,
}

impl Worker {
    async fn new(core: Arc<DataCore>, cmd_rx: UnboundedReceiver<GxsTransCmd>) -> Self {
        let save_file = core.get_config_dir().await.join(SAVE_FILE);
        let saved: Saved = std::fs::read(&save_file)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).map_err(|e| warn!("[gxs_trans] can't read {}: {e}", save_file.display())).ok())
            .unwrap_or_default();
        if !saved.outgoing.is_empty() {
            info!("[gxs_trans] {} mails waiting for their receipt", saved.outgoing.len());
        }
        Worker {
            core,
            cmd_rx,
            outgoing: saved.outgoing,
            seen: saved.seen,
            save_file,
            started: now(),
            changed: false,
            waiting_keys: HashMap::new(),
        }
    }

    fn save(&mut self) {
        if !self.changed {
            return;
        }
        self.changed = false;
        let saved = Saved { outgoing: self.outgoing.clone(), seen: self.seen.clone() };
        match serde_json::to_vec(&saved) {
            Ok(data) => {
                let tmp = self.save_file.with_extension("tmp");
                if let Err(e) = std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &self.save_file)) {
                    warn!("[gxs_trans] can't save {}: {e}", self.save_file.display());
                }
            }
            Err(e) => warn!("[gxs_trans] can't save: {e}"),
        }
    }

    async fn run(mut self) {
        // give the backend time to load and the friends time to connect
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut timer = tokio::time::interval(CHECK_EVERY);
        loop {
            select! {
                cmd = self.cmd_rx.recv() => match cmd {
                    Some(cmd) => self.handle_cmd(cmd),
                    None => break,
                },
                _ = timer.tick() => {
                    if let Err(err) = AssertUnwindSafe(self.check()).catch_unwind().await {
                        log::error!("[gxs_trans] check panicked: {}", crate::log_internal::panic_text(err.as_ref()));
                    }
                }
            }
            self.save();
        }
    }

    fn handle_cmd(&mut self, cmd: GxsTransCmd) {
        match cmd {
            GxsTransCmd::SendMail { from, to, data, mail_id, mail_sub } => {
                // the outbox sends again when the global router gave up; one copy here is enough
                if self.outgoing.iter().any(|o| o.mail_id == mail_id && o.mail_sub == mail_sub) {
                    return debug!("[gxs_trans] mail {mail_id} is already on its way");
                }
                let mut r = [0u8; 8];
                let _ = openssl::rand::rand_bytes(&mut r);
                let mut trans_id = u64::from_be_bytes(r);
                while self.outgoing.iter().any(|o| o.trans_id == trans_id) {
                    trans_id = trans_id.wrapping_add(1);
                }
                info!("[gxs_trans] mail {mail_id} from {from} to {to} queued");
                self.outgoing.push(Outgoing {
                    trans_id,
                    mail_id,
                    mail_sub,
                    from: from.to_string(),
                    to: to.to_string(),
                    data,
                    status: 0,
                    group_id: String::new(),
                    created: now(),
                    sent: 0,
                });
                self.changed = true;
            }
            GxsTransCmd::CancelMail { mail_id, mail_sub } => {
                let before = self.outgoing.len();
                self.outgoing.retain(|o| !(o.mail_id == mail_id && mail_sub.map_or(true, |s| s == o.mail_sub)));
                if self.outgoing.len() != before {
                    info!("[gxs_trans] mail {mail_id} cancelled");
                    self.changed = true;
                }
            }
        }
    }

    /// p3GxsTrans::service_tick() and handleResponse(): groups, messages, our mails
    async fn check(&mut self) {
        let core = self.core.clone();
        let store = core.get_service_data().gxs_trans();
        let t = now();
        let own: HashSet<String> = own_identity_ids(&self.core).await;
        if own.is_empty() {
            return;
        }

        // 1. groups: the preferred one has the biggest id; subscribe to it and to the
        //    ones used during the last 16 days, leave the others
        let mut groups = store.get_group_meta_all().await;
        if groups.is_empty() {
            if t - self.started < CREATE_GROUP_AFTER {
                return;
            }
            match crate::gxs::create_id::create_mail_group() {
                Ok(group) => {
                    info!("[gxs_trans] no mail group known, created {}", group.group_id);
                    if store.store_new_group(group).await.is_none() {
                        return warn!("[gxs_trans] could not store the new mail group");
                    }
                    groups = store.get_group_meta_all().await;
                }
                Err(e) => return warn!("[gxs_trans] can't create a mail group: {e}"),
            }
        }
        let preferred = groups.iter().map(|g| g.group_id.to_string()).max().unwrap_or_default();
        let stats: HashMap<String, u32> = store.group_stats().await.into_iter().map(|(id, _, last, _)| (id, last)).collect();

        let mut subscribed = vec![];
        for g in &groups {
            let id = g.group_id.to_string();
            let is_sub = g.subscribe_flags.intersects(SubscribeFlags::SUBSCRIBED | SubscribeFlags::ADMIN);
            let msgs = if is_sub { store.get_messages(&g.group_id).await } else { vec![] };
            let last = msgs
                .iter()
                .map(|m| m.publish_ts.max(0) as u64)
                .max()
                .unwrap_or(0)
                .max(*stats.get(&id).unwrap_or(&0) as u64)
                .max(g.publish_ts.max(0) as u64);
            let old = t.saturating_sub(last) > UNUSED_GROUP;
            if !is_sub && (!old || id == preferred) {
                info!("[gxs_trans] subscribing to mail group {id}");
                store.subscribe(&g.group_id, true).await;
                store.set_sync_period(&g.group_id, STORAGE_PERIOD as u32).await;
                continue; // its messages come with the next check
            }
            if is_sub && old && id != preferred && !g.subscribe_flags.contains(SubscribeFlags::ADMIN) {
                info!("[gxs_trans] leaving unused mail group {id}");
                store.subscribe(&g.group_id, false).await;
                continue;
            }
            if is_sub {
                subscribed.push((g.group_id.to_owned(), msgs));
            }
        }

        // 2. messages: author signatures, mails for us, receipts
        let ids = core.get_service_data().gxs_id();
        let mut status = vec![];
        let mut mails: HashMap<u64, Vec<String>> = HashMap::new();
        let mut receipts: Vec<(u64, String)> = vec![];
        let mut new_mails = vec![];
        for (_, msgs) in &subscribed {
            for m in msgs {
                let age = t.saturating_sub(m.publish_ts.max(0) as u64);
                if age > STORAGE_PERIOD + 86400 {
                    status.push((m.msg_id.to_owned(), -1));
                    continue;
                }
                if m.status & 1 == 0 {
                    // GxsSecurity::validateNxsMsg() with the author's key (MSG_AUTHEN_*_AUTHOR_SIGN)
                    let Some(author) = parse_gxs_id(&m.author_id) else {
                        status.push((m.msg_id.to_owned(), -1));
                        continue;
                    };
                    match ids.get_pub_keys_by_id(&author).await {
                        Some(key) => match crate::gxs::create_id::verify_msg_author_signature(&m.meta, &m.data, &key) {
                            Ok(true) => {
                                status.push((m.msg_id.to_owned(), 1));
                                self.waiting_keys.remove(&m.author_id);
                            }
                            _ => {
                                warn!("[gxs_trans] message {} has a wrong signature, deleted", m.msg_id);
                                status.push((m.msg_id.to_owned(), -1));
                                continue;
                            }
                        },
                        None => {
                            // the identity is asked from friends; drop the message after a day
                            let first = *self.waiting_keys.entry(m.author_id.to_owned()).or_insert(t);
                            if t - first > 86400 {
                                status.push((m.msg_id.to_owned(), -1));
                            }
                            continue;
                        }
                    }
                }
                match m.data.get(3) {
                    Some(&SUBTYPE_MAIL) => {
                        if let Some(mail) = MailItem::parse(&m.data) {
                            mails.entry(mail.mail_id).or_default().push(m.msg_id.to_owned());
                            if !self.seen.contains_key(&m.msg_id) {
                                new_mails.push((m.msg_id.to_owned(), m.author_id.to_owned(), mail));
                            }
                        }
                    }
                    Some(&SUBTYPE_RECEIPT) => {
                        if let Some(id) = parse_receipt(&m.data) {
                            receipts.push((id, m.author_id.to_owned()));
                        }
                    }
                    _ => {}
                }
            }
        }

        for (msg_id, author, mail) in new_mails {
            self.seen.insert(msg_id, t);
            self.changed = true;
            self.handle_mail(&own, &author, mail).await;
        }

        // receipts: our mail arrived; mails with a receipt can go (GxsTransIntegrityCleanupThread)
        for (mail_id, author) in &receipts {
            if own.contains(author) {
                if let Some(pos) = self.outgoing.iter().position(|o| o.trans_id == *mail_id && o.status == 1) {
                    let o = self.outgoing.remove(pos);
                    info!("[gxs_trans] mail {} arrived at {} (receipt)", o.mail_id, o.to);
                    crate::mail::distant_delivered(o.mail_id, o.mail_sub);
                    self.changed = true;
                }
            }
            for msg_id in mails.remove(mail_id).unwrap_or_default() {
                status.push((msg_id, -1));
            }
        }
        store.set_message_status(status).await;

        // 3. our mails: publish, give up after 15 days (the outbox sends them again)
        let mut i = 0;
        while i < self.outgoing.len() {
            let o = self.outgoing[i].clone();
            // to one of our own identities: the global router delivered it already
            if own.contains(&o.to) {
                self.outgoing.remove(i);
                self.changed = true;
                continue;
            }
            if o.status == 1 && t.saturating_sub(o.sent) > STORAGE_PERIOD {
                warn!("[gxs_trans] no receipt for mail {} after 15 days", o.mail_id);
                self.outgoing.remove(i);
                crate::mail::distant_failed(o.mail_id, o.mail_sub);
                self.changed = true;
                continue;
            }
            if o.status == 0 {
                if t.saturating_sub(o.created) > STORAGE_PERIOD {
                    warn!("[gxs_trans] mail {} could not be sent for 15 days, given up", o.mail_id);
                    self.outgoing.remove(i);
                    crate::mail::distant_failed(o.mail_id, o.mail_sub);
                    self.changed = true;
                    continue;
                }
                match self.publish(&o, &preferred).await {
                    Ok(()) => {
                        let o = &mut self.outgoing[i];
                        o.status = 1;
                        o.sent = t;
                        o.group_id = preferred.to_owned();
                        self.changed = true;
                    }
                    Err(e) => debug!("[gxs_trans] mail {} not sent yet: {e}", o.mail_id),
                }
            }
            i += 1;
        }

        // forget old "seen" entries (their messages are gone too)
        let before = self.seen.len();
        self.seen.retain(|_, ts| t.saturating_sub(*ts) < STORAGE_PERIOD + 2 * 86400);
        if self.seen.len() != before {
            self.changed = true;
        }
    }

    /// p3GxsTrans::handleEncryptedMail() / dispatchDecryptedMail()
    async fn handle_mail(&mut self, own: &HashSet<String>, author: &str, mail: MailItem) {
        let candidates: Vec<String> = own
            .iter()
            .filter(|id| {
                hex::decode(id)
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .map(|b| mail.maybe_for(&b))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if candidates.is_empty() {
            return;
        }
        let core = self.core.clone();
        let ids = core.get_service_data().gxs_id();
        for to in candidates {
            let clear = match mail.crypto {
                CRYPTO_RSA => {
                    let Some(to_id) = parse_gxs_id(&to) else { continue };
                    let Some(key) = ids.get_priv_keys_by_id(&to_id).await else { continue };
                    match crate::services::grouter::decrypt_with(key.key_data.as_slice(), &mail.payload) {
                        Ok(c) => c,
                        Err(_) => continue, // the hint matched by chance
                    }
                }
                CRYPTO_CLEAR => mail.payload.clone(),
                c => {
                    warn!("[gxs_trans] mail with unknown encryption {c}");
                    return;
                }
            };
            self.dispatch(author, &to, &clear).await;
            if mail.crypto == CRYPTO_RSA {
                return;
            }
        }
    }

    /// p3GxsTrans::dispatchDecryptedMail(): the receipt goes into the group, the mail to
    /// the mail store
    async fn dispatch(&mut self, from: &str, to: &str, clear: &[u8]) {
        let Some(service) = clear.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])) else { return };
        let Some((size, receipt_id, receipt_data, receipt_meta)) = parse_nxs_msg(&clear[2..]) else {
            return warn!("[gxs_trans] mail from {from} has no readable receipt");
        };
        let data = &clear[2 + size..];
        info!("[gxs_trans] mail for {to} from {from} ({} bytes)", data.len());

        // the presigned receipt: signed by the sender, checked like any message
        match crate::gxs::nxs::stored_msg(&receipt_id, receipt_data, receipt_meta) {
            Some(mut r) if r.author_id == from && parse_receipt(&r.data).is_some() => {
                let ok = match parse_gxs_id(from) {
                    Some(a) => match self.core.get_service_data().gxs_id().get_pub_keys_by_id(&a).await {
                        Some(key) => crate::gxs::create_id::verify_msg_author_signature(&r.meta, &r.data, &key).unwrap_or(false),
                        None => false,
                    },
                    None => false,
                };
                if ok {
                    r.status = 1;
                    r.recv_ts = now() as i64;
                    if !self.core.get_service_data().gxs_trans().store_own_message(r).await {
                        warn!("[gxs_trans] could not store the receipt");
                    }
                } else {
                    warn!("[gxs_trans] the receipt of a mail from {from} has a wrong signature");
                }
            }
            _ => warn!("[gxs_trans] mail from {from} has a broken receipt"),
        }

        if service != CLIENT_MAIL {
            return info!("[gxs_trans] mail for unknown client service {service}");
        }
        // acceptDataFromPeer(), same setting as the global router
        let accept = match crate::services::grouter::permission() {
            0 => true,
            1 => self.core.regular_contacts().await.contains(&from.to_string()),
            _ => false,
        };
        if !accept {
            return info!("[gxs_trans] distant mail from {from} refused (permission)");
        }
        crate::mail::receive_distant(data, from, to);
    }

    /// p3GxsTrans::locked_processOutgoingRecord(): receipt, payload, encryption, publish
    async fn publish(&self, o: &Outgoing, preferred: &str) -> Result<(), String> {
        let store = self.core.get_service_data().gxs_trans();
        let ids = self.core.get_service_data().gxs_id();
        let group_id: GxsGroupId = parse_group_id(preferred).ok_or("no mail group yet")?;
        let group = store.get_group_meta(&group_id).await.ok_or("no mail group yet")?;
        if !group.subscribe_flags.intersects(SubscribeFlags::SUBSCRIBED | SubscribeFlags::ADMIN) {
            return Err("not subscribed to the mail group yet".into());
        }
        let from: GxsId = parse_gxs_id(&o.from).ok_or("bad sender id")?;
        let to: GxsId = parse_gxs_id(&o.to).ok_or("bad recipient id")?;
        let own_key = ids.get_priv_keys_by_id(&from).await.ok_or("no private key for the sender")?;
        let to_key = ids.get_pub_keys_by_id(&to).await.ok_or("the recipient's key is not known yet")?;
        let zero = [0u8; 20];
        let group_bytes = hex::decode(preferred).map_err(|e| e.to_string())?;

        // the receipt, signed now, sent back by the recipient
        let (rid, rdata, rmeta) = crate::gxs::create_id::create_signed_message(
            [0x02, 0x02, 0x30, SUBTYPE_RECEIPT],
            o.trans_id.to_be_bytes().to_vec(),
            &group_id,
            &zero,
            &zero,
            Some((&from, &own_key)),
            None,
            "",
        )?;
        let mut payload = CLIENT_MAIL.to_be_bytes().to_vec();
        payload.extend(nxs_msg(&rid, &group_bytes, &rdata, &rmeta));
        payload.extend(&o.data);
        let encrypted = crate::services::grouter::encrypt_for(to_key.key_data.as_slice(), &payload)?;

        // the hint: recipient OR random bits (saltRecipientHint)
        let mut salt = [0u8; 16];
        openssl::rand::rand_bytes(&mut salt).map_err(|e| e.to_string())?;
        let to_bytes: [u8; 16] = hex::decode(&o.to).ok().and_then(|b| b.try_into().ok()).ok_or("bad recipient id")?;
        let mut hint = [0u8; 16];
        for i in 0..16 {
            hint[i] = to_bytes[i] | salt[i];
        }
        let mail = MailItem { mail_id: o.trans_id, crypto: CRYPTO_RSA, hint, payload: encrypted };
        let (msg_id, data, meta) = crate::gxs::create_id::create_signed_message(
            [0x02, 0x02, 0x30, SUBTYPE_MAIL],
            mail.body(),
            &group_id,
            &zero,
            &zero,
            Some((&from, &own_key)),
            None,
            "",
        )?;
        let t = now() as i64;
        let msg = StoredMsg {
            msg_id: hex::encode(msg_id),
            group_id: preferred.to_owned(),
            thread_id: String::new(),
            parent_id: String::new(),
            orig_msg_id: hex::encode(msg_id),
            author_id: o.from.to_owned(),
            name: String::new(),
            publish_ts: t,
            data,
            meta,
            recv_ts: t,
            status: 1,
            flags: 0,
        };
        if !store.store_own_message(msg).await {
            return Err("could not store the mail".into());
        }
        info!("[gxs_trans] mail {} to {} published in {preferred}", o.mail_id, o.to);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint() {
        let id = [0x12u8; 16];
        let mut hint = id;
        hint[3] |= 0x80;
        let m = MailItem { mail_id: 1, crypto: CRYPTO_RSA, hint, payload: vec![] };
        assert!(m.maybe_for(&id));
        assert!(!m.maybe_for(&[0x13u8; 16]));
    }

    #[test]
    fn mail_item_roundtrip() {
        let m = MailItem { mail_id: 0x0102030405060708, crypto: CRYPTO_RSA, hint: [7; 16], payload: vec![1, 2, 3] };
        let data = item(SUBTYPE_MAIL, &m.body());
        let p = MailItem::parse(&data).unwrap();
        assert_eq!(p.mail_id, m.mail_id);
        assert_eq!(p.hint, m.hint);
        assert_eq!(p.payload, m.payload);
    }

    #[test]
    fn nxs_roundtrip() {
        let b = nxs_msg(&[5; 20], &[6; 16], b"data", b"meta");
        let mut all = b.clone();
        all.extend(b"rest");
        let (size, id, data, meta) = parse_nxs_msg(&all).unwrap();
        assert_eq!(size, b.len());
        assert_eq!(id, [5; 20]);
        assert_eq!(data, b"data");
        assert_eq!(meta, b"meta");
    }
}
