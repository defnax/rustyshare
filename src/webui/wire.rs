//! rsWire JSON API, like libretroshare's `retroshare/rswire.h` (p3Wire): RetroShare's
//! Twitter.
//!
//! - a wire account is a GXS group (`RsGxsWireGroupItem`, sub type 0x02): name, owner
//!   identity (author), tagline, location, headshot (avatar), masthead (banner)
//! - following an account = subscribing to its group
//! - pulses (`RsGxsWirePulseItem`, sub type 0x03): text, type, sentiment, a reference to
//!   another pulse (group, name, orig msg id, author, time, text, image count) and up to 4
//!   images
//!   - ORIGINAL: a new pulse in your own group (signed with the group's publish key and
//!     your identity)
//!   - RESPONSE | REPLY / REPUBLISH / LIKE: a top level pulse in your group pointing to
//!     the parent pulse, plus a REFERENCE | same type: a child message in the parent's
//!     group (author signed) pointing back, so the parent's followers learn about it
//!     (p3Wire::createReplyPulse())
//! - like rsWire, #hashtags and @mentions are found in the text (they are not stored
//!   separately); search, trends and notifications (replies, republishes, likes and
//!   mentions of your pulses) work on the pulses rustyshare has

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use actix_web::{post, web, Responder, Result};
use retroshare_compat::{
    basics::{GxsGroupId, GxsId},
    gxs::sqlite::{
        database::StoredMsg,
        types::{GxsGroup, SubscribeFlags},
    },
    tlv::tlv_keys::{KeySignType, TlvKeyFlags},
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::channels::{data_url, own_identity_ids, picture_from_page, waited_too_long};
use crate::model::DataCore;

const SUBTYPE_PULSE: u8 = 0x03;
// WIRE_PULSE_TYPE_*
const ORIGINAL: u32 = 0x0001;
const RESPONSE: u32 = 0x0002;
const REFERENCE: u32 = 0x0004;
const REPLY: u32 = 0x0100;
const REPUBLISH: u32 = 0x0200;
const LIKE: u32 = 0x0400;
/// a GXS item is at most 256 kB; images are scaled down by the page
const MAX_PULSE_IMAGES: usize = 200 * 1024;
const MAX_TEXT: usize = 2000;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn parse_group_id(id: &str) -> Option<GxsGroupId> {
    match hex::decode(id.trim()) {
        Ok(b) if b.len() == 16 => Some(GxsGroupId::from(b)),
        _ => None,
    }
}

fn parse_gxs_id(id: &str) -> Option<GxsId> {
    match hex::decode(id.trim()) {
        Ok(b) if b.len() == 16 => Some(b.into()),
        _ => None,
    }
}

fn fail(msg: &str) -> web::Json<Value> {
    web::Json(json!({ "retval": false, "errorMessage": msg }))
}

fn tlv(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut out = ty.to_be_bytes().to_vec();
    out.extend(((body.len() + 6) as u32).to_be_bytes());
    out.extend(body);
    out
}

/// reads items in RetroShare's serial order
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn tlv(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.b.get(self.pos + 2..self.pos + 6)?.try_into().ok()?) as usize;
        if len < 6 {
            return None;
        }
        let v = self.b.get(self.pos + 6..self.pos + len)?;
        self.pos += len;
        Some(v)
    }
    fn string(&mut self) -> Option<String> {
        self.tlv().map(|v| String::from_utf8_lossy(v).into_owned())
    }
    fn u32_param(&mut self) -> Option<u32> {
        let v = self.tlv()?;
        Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
    }
    fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(v)
    }
    /// RsGxsImage: u32 length + bytes
    fn image(&mut self) -> Option<Vec<u8>> {
        let n = u32::from_be_bytes(self.raw(4)?.try_into().ok()?) as usize;
        Some(self.raw(n)?.to_vec())
    }
}

/// RsWireGroup data
#[derive(Default)]
struct WireGroup {
    tagline: String,
    location: String,
    headshot: Vec<u8>,
    masthead: Vec<u8>,
}

fn parse_group(data: &[u8]) -> WireGroup {
    let mut g = WireGroup::default();
    if data.get(..4) != Some(&[0x02, 0x02, 0x14, 0x02][..]) {
        return g;
    }
    let mut r = Reader { b: data, pos: 8 };
    g.tagline = r.string().unwrap_or_default();
    g.location = r.string().unwrap_or_default();
    g.headshot = r.image().unwrap_or_default();
    g.masthead = r.image().unwrap_or_default();
    g
}

/// RsWirePulse
#[derive(Default, Clone)]
struct Pulse {
    text: String,
    ptype: u32,
    sentiment: u32,
    ref_group: String,
    ref_group_name: String,
    ref_orig: String,
    ref_author: String,
    ref_ts: i64,
    ref_text: String,
    ref_images: u32,
    images: Vec<Vec<u8>>,
}

fn parse_pulse(data: &[u8]) -> Option<Pulse> {
    if data.get(..4)? != &[0x02, 0x02, 0x14, SUBTYPE_PULSE][..] {
        return None;
    }
    let mut r = Reader { b: data, pos: 8 };
    let mut p = Pulse {
        text: r.string()?,
        ptype: r.u32_param()?,
        sentiment: r.u32_param()?,
        ref_group: hex::encode(r.raw(16)?),
        ref_group_name: r.string()?,
        ref_orig: hex::encode(r.raw(20)?),
        ref_author: hex::encode(r.raw(16)?),
        ref_ts: i64::from_be_bytes(r.raw(8)?.try_into().ok()?),
        ref_text: r.string()?,
        ref_images: r.u32_param()?,
        images: vec![],
    };
    // version 2: four images (older pulses end here)
    for _ in 0..4 {
        match r.image() {
            Some(img) if !img.is_empty() => p.images.push(img),
            Some(_) => {}
            None => break,
        }
    }
    let zero16 = "0".repeat(32);
    let zero20 = "0".repeat(40);
    if p.ref_group == zero16 {
        p.ref_group.clear();
    }
    if p.ref_orig == zero20 {
        p.ref_orig.clear();
    }
    if p.ref_author == zero16 {
        p.ref_author.clear();
    }
    Some(p)
}

fn pulse_body(p: &Pulse) -> Vec<u8> {
    let hex_or_zero = |h: &str, n: usize| hex::decode(h).ok().filter(|b| b.len() == n).unwrap_or_else(|| vec![0; n]);
    let mut b = tlv(0x0057, p.text.as_bytes());
    b.extend(tlv(0x0030, &p.ptype.to_be_bytes()));
    b.extend(tlv(0x0030, &p.sentiment.to_be_bytes()));
    b.extend(hex_or_zero(&p.ref_group, 16));
    b.extend(tlv(0x0051, p.ref_group_name.as_bytes()));
    b.extend(hex_or_zero(&p.ref_orig, 20));
    b.extend(hex_or_zero(&p.ref_author, 16));
    b.extend(p.ref_ts.to_be_bytes());
    b.extend(tlv(0x0057, p.ref_text.as_bytes()));
    b.extend(tlv(0x0030, &p.ref_images.to_be_bytes()));
    for i in 0..4 {
        let img = p.images.get(i).map(|v| v.as_slice()).unwrap_or(&[]);
        b.extend((img.len() as u32).to_be_bytes());
        b.extend(img);
    }
    b
}

fn kind_of(t: u32) -> &'static str {
    if t & LIKE != 0 {
        "like"
    } else if t & REPUBLISH != 0 {
        "republish"
    } else if t & REPLY != 0 {
        "reply"
    } else {
        "original"
    }
}

/// `#tags` (or `@mentions` with `mark` '@') in a text, lower case, without the mark;
/// like the page: the mark starts a word, letters, digits and `_` follow
fn marked_words(text: &str, mark: char) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == mark && (i == 0 || chars[i - 1].is_whitespace()) {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j > i + 1 {
                let word = chars[i + 1..j].iter().collect::<String>().to_lowercase();
                if !out.contains(&word) {
                    out.push(word);
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// the @handle the page shows for an identity name (no spaces, lower case)
fn handle_of(name: &str) -> String {
    name.split_whitespace().collect::<String>().to_lowercase()
}

/// a checked pulse with where it lives
#[derive(Clone)]
struct Msg {
    id: String,
    group: String,
    author: String,
    ts: i64,
    is_ref: bool,
    /// references: the pulse they belong to
    thread: String,
    pulse: Pulse,
}

async fn id_names(state: &DataCore) -> HashMap<String, String> {
    state
        .get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .into_iter()
        .map(|g| (g.group_id.to_string(), g.group_name))
        .collect()
}

/// The checked pulses of a group, like RsGenExchange::validateMsg() with p3Wire's
/// policy: top level pulses need the group's publish signature and the author's,
/// references the author's (unknown author: waits; wrong signature: deleted).
async fn group_pulses(state: &DataCore, group: &GxsGroup) -> Vec<Msg> {
    let store = state.get_service_data().gxs_wire();
    let ids = state.get_service_data().gxs_id();
    let publish_key = group.keys.public_keys.iter().find(|k| k.key_flags.contains(TlvKeyFlags::DISTRIBUTE_PUBLISH)).cloned();
    let mut out = vec![];
    let mut status = vec![];
    for m in store.get_messages(&group.group_id).await {
        let Some(pulse) = parse_pulse(&m.data) else { continue };
        let top = m.parent_id.is_empty() || m.parent_id.chars().all(|c| c == '0');
        if m.status & 1 == 0 {
            let author_ok = match parse_gxs_id(&m.author_id) {
                None => Some(false),
                Some(a) => match ids.get_pub_keys_by_id(&a).await {
                    Some(key) => Some(crate::gxs::create_id::verify_msg_author_signature(&m.meta, &m.data, &key).unwrap_or(false)),
                    None if waited_too_long(&m.msg_id) => Some(false),
                    None => None,
                },
            };
            let publish_ok = !top
                || publish_key
                    .as_ref()
                    .map(|k| crate::gxs::create_id::verify_msg_signature(&m.meta, &m.data, k, KeySignType::IndexAuthenPublish).unwrap_or(false))
                    .unwrap_or(false);
            match author_ok {
                None => continue,
                Some(true) if publish_ok => status.push((m.msg_id.to_owned(), 1)),
                _ => {
                    log::warn!("[wire] pulse {} has a wrong or missing signature, deleted", m.msg_id);
                    status.push((m.msg_id.to_owned(), -1));
                    continue;
                }
            }
        }
        let id = if m.orig_msg_id.is_empty() { m.msg_id.to_owned() } else { m.orig_msg_id.to_owned() };
        out.push(Msg {
            id,
            group: m.group_id.to_owned(),
            author: m.author_id.to_owned(),
            ts: m.publish_ts,
            is_ref: !top,
            thread: m.thread_id.to_owned(),
            pulse,
        });
    }
    if !status.is_empty() {
        store.set_message_status(status).await;
    }
    out
}

/// what the page needs about an account
fn group_json(g: &GxsGroup, data: &WireGroup, names: &HashMap<String, String>, with_masthead: bool) -> Value {
    let author = g.author_id.to_string();
    json!({
        "id": g.group_id.to_string(),
        "name": g.group_name,
        "authorId": author,
        "authorName": names.get(&author).cloned().unwrap_or_default(),
        "tagline": data.tagline,
        "location": data.location,
        "headshot": data_url(&data.headshot),
        "masthead": if with_masthead { data_url(&data.masthead) } else { String::new() },
        "hasMasthead": !data.masthead.is_empty(),
        "own": g.subscribe_flags.contains(SubscribeFlags::ADMIN),
        "following": g.subscribe_flags.contains(SubscribeFlags::SUBSCRIBED),
        "created": g.publish_ts,
        "lastPost": g.last_post,
    })
}

/// all accounts with their data
async fn all_groups(state: &DataCore) -> Vec<(GxsGroup, WireGroup)> {
    let store = state.get_service_data().gxs_wire();
    let mut out = vec![];
    for g in store.get_group_meta_all().await {
        let data = match store.get_group_with_data(&g.group_id).await {
            Some(full) => parse_group(&full.get_blobs().nxs_data),
            None => WireGroup::default(),
        };
        out.push((g, data));
    }
    out
}

#[post("/getGroups")]
pub async fn get_groups(state: web::Data<Arc<DataCore>>) -> Result<impl Responder> {
    let names = id_names(&state).await;
    let groups: Vec<Value> = all_groups(&state).await.iter().map(|(g, d)| group_json(g, d, &names, false)).collect();
    Ok(web::Json(json!({ "retval": true, "groups": groups })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupIn {
    group_id: String,
}

#[post("/getGroup")]
pub async fn get_group(state: web::Data<Arc<DataCore>>, params: web::Json<GroupIn>) -> Result<impl Responder> {
    let Some(gid) = parse_group_id(&params.group_id) else { return Ok(fail("bad id")) };
    let Some(g) = state.get_service_data().gxs_wire().get_group_with_data(&gid).await else { return Ok(fail("unknown account")) };
    let data = parse_group(&g.get_blobs().nxs_data);
    let names = id_names(&state).await;
    Ok(web::Json(json!({ "retval": true, "group": group_json(&g, &data, &names, true) })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGroupIn {
    #[serde(default)]
    group_id: String,
    name: String,
    #[serde(default)]
    author_id: String,
    #[serde(default)]
    tagline: String,
    #[serde(default)]
    location: String,
    /// data URLs; `None` keeps the old picture when editing
    headshot: Option<String>,
    masthead: Option<String>,
}

/// p3Wire::createGroup() / editWire()
#[post("/createGroup")]
pub async fn create_group(state: web::Data<Arc<DataCore>>, params: web::Json<CreateGroupIn>) -> Result<impl Responder> {
    let name = params.name.trim();
    if name.is_empty() {
        return Ok(fail("the account needs a name"));
    }
    let store = state.get_service_data().gxs_wire();
    let ids = state.get_service_data().gxs_id();
    let pic = |p: &Option<String>| -> std::result::Result<Option<Vec<u8>>, String> { p.as_deref().map(picture_from_page).transpose() };
    let (headshot, masthead) = match (pic(&params.headshot), pic(&params.masthead)) {
        (Ok(h), Ok(m)) => (h, m),
        (Err(e), _) | (_, Err(e)) => return Ok(fail(&e)),
    };
    if !params.group_id.is_empty() {
        // a new version of our account
        let Some(gid) = parse_group_id(&params.group_id) else { return Ok(fail("bad id")) };
        let Some(old) = store.get_group_with_data(&gid).await else { return Ok(fail("unknown account")) };
        if !old.subscribe_flags.contains(SubscribeFlags::ADMIN) {
            return Ok(fail("that is not your account"));
        }
        let Some(key) = ids.get_priv_keys_by_id(&old.author_id).await else { return Ok(fail("the owner identity is missing")) };
        let before = parse_group(&old.get_blobs().nxs_data);
        let group = match crate::gxs::create_id::update_wire_group(
            &old,
            name,
            (&old.author_id, &key),
            params.tagline.trim(),
            params.location.trim(),
            headshot.as_deref().unwrap_or(&before.headshot),
            masthead.as_deref().unwrap_or(&before.masthead),
        ) {
            Ok(g) => g,
            Err(e) => return Ok(fail(&e)),
        };
        if store.store_new_group(group).await.is_none() {
            return Ok(fail("could not store the account"));
        }
        return Ok(web::Json(json!({ "retval": true, "groupId": params.group_id })));
    }
    let Some(author) = parse_gxs_id(&params.author_id) else { return Ok(fail("choose one of your identities")) };
    let Some(key) = ids.get_priv_keys_by_id(&author).await else { return Ok(fail("that is not one of your identities")) };
    let group = match crate::gxs::create_id::create_wire_group(
        name,
        (&author, &key),
        params.tagline.trim(),
        params.location.trim(),
        headshot.as_deref().unwrap_or(&[]),
        masthead.as_deref().unwrap_or(&[]),
    ) {
        Ok(g) => g,
        Err(e) => return Ok(fail(&e)),
    };
    let id = group.group_id.to_string();
    if store.store_new_group(group).await.is_none() {
        return Ok(fail("could not store the account"));
    }
    log::info!("[wire] created account {name:?} ({id})");
    Ok(web::Json(json!({ "retval": true, "groupId": id })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FollowIn {
    group_id: String,
    follow: bool,
}

/// following = subscribing to the account's group
#[post("/follow")]
pub async fn follow(state: web::Data<Arc<DataCore>>, params: web::Json<FollowIn>) -> Result<impl Responder> {
    let Some(gid) = parse_group_id(&params.group_id) else { return Ok(fail("bad id")) };
    let ok = state.get_service_data().gxs_wire().subscribe(&gid, params.follow).await;
    Ok(web::Json(json!({ "retval": ok })))
}

// --- timeline ------------------------------------------------------------------------

/// pulses of the groups we read, with the interactions between them
struct Feed {
    msgs: Vec<Msg>,
    own: HashSet<String>,
    names: HashMap<String, String>,
}

impl Feed {
    /// the replies / republishes / likes of a pulse: responses we have, and references
    /// in its group whose response we don't have (one entry per response)
    fn reactions(&self, id: &str) -> Vec<(String, u32, String)> {
        let mut seen: HashMap<String, (u32, String)> = HashMap::new();
        for m in &self.msgs {
            if !m.is_ref && m.pulse.ptype & RESPONSE != 0 && m.pulse.ref_orig == id {
                seen.insert(m.id.to_owned(), (m.pulse.ptype, m.author.to_owned()));
            }
        }
        for m in &self.msgs {
            if m.is_ref && m.pulse.ptype & REFERENCE != 0 && !m.pulse.ref_orig.is_empty() {
                // a reference's thread is the parent; its ref is the response
                if m.thread == id {
                    seen.entry(m.pulse.ref_orig.to_owned()).or_insert((m.pulse.ptype, m.author.to_owned()));
                }
            }
        }
        seen.into_iter().map(|(k, (t, a))| (k, t, a)).collect()
    }

    fn json(&self, m: &Msg, groups: &HashMap<String, (String, String)>) -> Value {
        let reactions = self.reactions(&m.id);
        let count = |t: u32| reactions.iter().filter(|r| r.1 & t != 0).count();
        let mine = |t: u32| reactions.iter().any(|r| r.1 & t != 0 && self.own.contains(&r.2));
        let p = &m.pulse;
        let (gname, _) = groups.get(&m.group).cloned().unwrap_or_default();
        json!({
            "id": m.id,
            "groupId": m.group,
            "groupName": gname,
            "authorId": m.author,
            "authorName": self.names.get(&m.author).cloned().unwrap_or_default(),
            "ts": m.ts,
            "kind": kind_of(p.ptype),
            "text": p.text,
            "sentiment": p.sentiment,
            "images": p.images.iter().map(|i| data_url(i)).collect::<Vec<_>>(),
            "ref": if p.ref_orig.is_empty() { Value::Null } else { json!({
                "groupId": p.ref_group,
                "groupName": p.ref_group_name,
                "id": p.ref_orig,
                "authorId": p.ref_author,
                "authorName": self.names.get(&p.ref_author).cloned().unwrap_or_default(),
                "ts": p.ref_ts,
                "text": p.ref_text,
                "images": p.ref_images,
                // the referenced pulse itself, when we have it (for its pictures)
                "pictures": self.msgs.iter().find(|x| x.id == p.ref_orig && !x.is_ref).map(|x| x.pulse.images.iter().map(|i| data_url(i)).collect::<Vec<_>>()).unwrap_or_default(),
            }) },
            "replies": count(REPLY),
            "republishes": count(REPUBLISH),
            "likes": count(LIKE),
            "liked": mine(LIKE),
            "republished": mine(REPUBLISH),
            "own": self.own.contains(&m.author),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineIn {
    /// "home" (accounts you follow and your own), "group", "thread" or "search"
    #[serde(default)]
    mode: String,
    #[serde(default)]
    group_id: String,
    /// thread: the pulse
    #[serde(default)]
    msg_id: String,
    /// search: "#tag", or words in the text or the author's name
    #[serde(default)]
    query: String,
}

async fn load_feed(state: &DataCore, groups: &[(GxsGroup, WireGroup)], read: impl Fn(&GxsGroup) -> bool) -> Feed {
    let mut msgs = vec![];
    for (g, _) in groups {
        if read(g) {
            msgs.extend(group_pulses(state, g).await);
        }
    }
    Feed { msgs, own: own_identity_ids(state).await, names: id_names(state).await }
}

/// rsWire::getPulsesForGroups() / getPulseFocus(), shaped for a Twitter like page
#[post("/timeline")]
pub async fn timeline(state: web::Data<Arc<DataCore>>, params: web::Json<TimelineIn>) -> Result<impl Responder> {
    let groups = all_groups(&state).await;
    let followed = |g: &GxsGroup| g.subscribe_flags.intersects(SubscribeFlags::SUBSCRIBED | SubscribeFlags::ADMIN);
    let gid = params.group_id.trim().to_lowercase();
    // for a group or a thread, also read that group when we don't follow it; a search
    // looks at everything we have
    let search = params.mode == "search";
    let feed = load_feed(&state, &groups, |g| search || followed(g) || g.group_id.to_string() == gid).await;
    let names = id_names(&state).await;
    let ginfo: HashMap<String, (String, String)> =
        groups.iter().map(|(g, d)| (g.group_id.to_string(), (g.group_name.to_owned(), data_url(&d.headshot)))).collect();
    let accounts: HashMap<String, Value> = groups
        .iter()
        .filter(|(g, _)| feed.msgs.iter().any(|m| m.group == g.group_id.to_string()) || g.group_id.to_string() == gid)
        .map(|(g, d)| (g.group_id.to_string(), group_json(g, d, &names, false)))
        .collect();

    let top: Vec<&Msg> = feed.msgs.iter().filter(|m| !m.is_ref).collect();
    let mut list: Vec<&Msg> = match params.mode.as_str() {
        "group" => top.iter().copied().filter(|m| m.group == gid).collect(),
        "thread" => {
            let id = params.msg_id.trim().to_lowercase();
            let mut l: Vec<&Msg> = top.iter().copied().filter(|m| m.id == id).collect();
            // the replies we have
            let mut replies: Vec<&Msg> = top.iter().copied().filter(|m| m.pulse.ptype & RESPONSE != 0 && m.pulse.ptype & REPLY != 0 && m.pulse.ref_orig == id).collect();
            replies.sort_by_key(|m| m.ts);
            l.extend(replies);
            l
        }
        "search" => {
            let q = params.query.trim().to_lowercase();
            let pulses = top.iter().copied().filter(|m| m.pulse.ptype & LIKE == 0);
            match q.strip_prefix('#') {
                Some(tag) => pulses.filter(|m| marked_words(&m.pulse.text, '#').iter().any(|t| t == tag)).collect(),
                None if q.is_empty() => vec![],
                None => pulses
                    .filter(|m| {
                        m.pulse.text.to_lowercase().contains(&q)
                            || names.get(&m.author).map(|n| n.to_lowercase().contains(&q)).unwrap_or(false)
                    })
                    .collect(),
            }
        }
        // home: followed accounts, no likes (like Twitter)
        _ => top.iter().copied().filter(|m| m.pulse.ptype & LIKE == 0).collect(),
    };
    if params.mode != "thread" {
        list.sort_by_key(|m| std::cmp::Reverse(m.ts));
        list.truncate(300);
    }
    let mut pulses: Vec<Value> = list.iter().map(|m| feed.json(m, &ginfo)).collect();
    // thread: replies we only know from their reference in the parent's group
    if params.mode == "thread" {
        let id = params.msg_id.trim().to_lowercase();
        let have: HashSet<String> = list.iter().map(|m| m.id.to_owned()).collect();
        for m in feed.msgs.iter().filter(|m| m.is_ref && m.pulse.ptype & REPLY != 0 && m.thread == id) {
            if have.contains(&m.pulse.ref_orig) {
                continue;
            }
            let p = &m.pulse;
            pulses.push(json!({
                "id": p.ref_orig, "groupId": p.ref_group, "groupName": p.ref_group_name,
                "authorId": p.ref_author, "authorName": names.get(&p.ref_author).cloned().unwrap_or_default(),
                "ts": p.ref_ts, "kind": "reply", "text": p.ref_text, "images": [], "ref": Value::Null,
                "replies": 0, "republishes": 0, "likes": 0, "liked": false, "republished": false,
                "own": feed.own.contains(&p.ref_author), "partial": true,
            }));
        }
    }
    Ok(web::Json(json!({ "retval": true, "pulses": pulses, "accounts": accounts })))
}

// --- trends, notifications ------------------------------------------------------------------

/// the #tags used most in the last week (Twitter's "Trends")
#[post("/trends")]
pub async fn trends(state: web::Data<Arc<DataCore>>) -> Result<impl Responder> {
    let groups = all_groups(&state).await;
    let feed = load_feed(&state, &groups, |_| true).await;
    let since = now() - 7 * 86400;
    let mut counts: HashMap<String, (usize, i64)> = HashMap::new();
    for m in feed.msgs.iter().filter(|m| !m.is_ref && m.ts >= since && m.pulse.ptype & LIKE == 0) {
        for tag in marked_words(&m.pulse.text, '#') {
            let e = counts.entry(tag).or_insert((0, 0));
            e.0 += 1;
            e.1 = e.1.max(m.ts);
        }
    }
    let mut list: Vec<(String, (usize, i64))> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(b.1 .1.cmp(&a.1 .1)));
    let tags: Vec<Value> = list.into_iter().take(10).map(|(tag, (n, _))| json!({ "tag": tag, "count": n })).collect();
    Ok(web::Json(json!({ "retval": true, "tags": tags })))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NotificationsIn {
    /// events newer than this are unread (the page remembers when you looked)
    #[serde(default)]
    since: i64,
    /// new pulses of followed accounts newer than this are counted
    #[serde(default)]
    home_since: i64,
}

/// What happened to your pulses: replies, republishes and likes (from the references
/// other accounts put in your groups, or their responses when we follow them) and
/// pulses that mention you; plus the number of new pulses of the accounts you follow
/// (like RetroShare's WireUserNotify).
#[post("/notifications")]
pub async fn notifications(state: web::Data<Arc<DataCore>>, params: web::Json<NotificationsIn>) -> Result<impl Responder> {
    let groups = all_groups(&state).await;
    let followed = |g: &GxsGroup| g.subscribe_flags.intersects(SubscribeFlags::SUBSCRIBED | SubscribeFlags::ADMIN);
    let own_groups: HashSet<String> = groups
        .iter()
        .filter(|(g, _)| g.subscribe_flags.contains(SubscribeFlags::ADMIN))
        .map(|(g, _)| g.group_id.to_string())
        .collect();
    let feed = load_feed(&state, &groups, |g| followed(g)).await;
    let own_pulses: HashMap<&str, &Msg> = feed
        .msgs
        .iter()
        .filter(|m| !m.is_ref && own_groups.contains(&m.group))
        .map(|m| (m.id.as_str(), m))
        .collect();
    let own_handles: HashSet<String> =
        feed.own.iter().filter_map(|id| feed.names.get(id)).map(|n| handle_of(n)).collect();
    let name = |id: &str| feed.names.get(id).cloned().unwrap_or_default();
    let kind = |t: u32| if t & LIKE != 0 { "like" } else if t & REPUBLISH != 0 { "republish" } else { "reply" };
    let target = |m: &Msg| json!({ "id": m.id, "groupId": m.group, "text": m.pulse.text, "images": m.pulse.images.len() });

    // by response id: a response we have beats its reference
    let mut events: HashMap<String, Value> = HashMap::new();
    for m in &feed.msgs {
        if feed.own.contains(&m.author) {
            continue;
        }
        if m.is_ref {
            // a reference in one of our groups, child of one of our pulses
            let Some(t) = own_pulses.get(m.thread.as_str()) else { continue };
            if m.pulse.ptype & REFERENCE == 0 || m.pulse.ref_orig.is_empty() {
                continue;
            }
            events.entry(m.pulse.ref_orig.to_owned()).or_insert_with(|| {
                json!({
                    "id": m.pulse.ref_orig, "kind": kind(m.pulse.ptype), "ts": m.ts,
                    "authorId": m.author, "authorName": name(&m.author),
                    "groupId": m.pulse.ref_group, "groupName": m.pulse.ref_group_name,
                    "text": m.pulse.ref_text, "target": target(*t),
                })
            });
        } else if m.pulse.ptype & RESPONSE != 0 {
            let Some(t) = own_pulses.get(m.pulse.ref_orig.as_str()) else { continue };
            events.insert(
                m.id.to_owned(),
                json!({
                    "id": m.id, "kind": kind(m.pulse.ptype), "ts": m.ts,
                    "authorId": m.author, "authorName": name(&m.author),
                    "groupId": m.group, "text": m.pulse.text, "target": target(*t),
                }),
            );
        } else if marked_words(&m.pulse.text, '@').iter().any(|w| own_handles.contains(w)) {
            events.entry(m.id.to_owned()).or_insert_with(|| {
                json!({
                    "id": m.id, "kind": "mention", "ts": m.ts,
                    "authorId": m.author, "authorName": name(&m.author),
                    "groupId": m.group, "text": m.pulse.text, "target": Value::Null,
                })
            });
        }
    }
    let mut events: Vec<Value> = events.into_values().collect();
    events.sort_by_key(|e| std::cmp::Reverse(e["ts"].as_i64().unwrap_or(0)));
    events.truncate(200);
    let unread = events.iter().filter(|e| e["ts"].as_i64().unwrap_or(0) > params.since).count();
    let new_pulses = feed
        .msgs
        .iter()
        .filter(|m| !m.is_ref && !own_groups.contains(&m.group) && m.ts > params.home_since && m.pulse.ptype & LIKE == 0)
        .count();
    Ok(web::Json(json!({ "retval": true, "events": events, "unread": unread, "newPulses": new_pulses })))
}

// --- posting -----------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PulseIn {
    /// the account to post with
    group_id: String,
    #[serde(default)]
    text: String,
    /// data URLs, at most 4
    #[serde(default)]
    images: Vec<String>,
    /// replies: "reply", "republish" or "like", and the pulse
    #[serde(default)]
    reply_type: String,
    #[serde(default)]
    reply_group_id: String,
    #[serde(default)]
    reply_msg_id: String,
}

/// publishes a pulse; top level ones with the group's publish key too
async fn publish(state: &DataCore, group_id: &GxsGroupId, author: GxsId, pulse: &Pulse, thread: Option<&str>) -> std::result::Result<String, String> {
    let ids = state.get_service_data().gxs_id();
    let own_group = state.get_service_data().gxs_wire().get_group_meta(group_id).await.ok_or("unknown account")?;
    let key = ids.get_priv_keys_by_id(&author).await.ok_or("the identity's key is missing")?;
    let body = pulse_body(pulse);
    if body.len() + 1024 > 250 * 1024 {
        return Err("the pulse is too big (smaller pictures)".into());
    }
    let zero = [0u8; 20];
    let thread_id: [u8; 20] = match thread {
        Some(t) => hex::decode(t).ok().and_then(|b| b.try_into().ok()).ok_or("bad pulse id")?,
        None => zero,
    };
    let publish_key = if thread.is_none() {
        Some(
            own_group
                .keys
                .private_keys
                .iter()
                .find(|k| k.key_flags.contains(TlvKeyFlags::DISTRIBUTE_PUBLISH) && k.key_flags.contains(TlvKeyFlags::TYPE_FULL))
                .cloned()
                .ok_or("you can only post in your own account")?,
        )
    } else {
        None
    };
    let mut title: String = pulse.text.chars().take(50).collect();
    if title.len() > 50 {
        title = title.chars().take(20).collect();
    }
    let (msg_id, data, meta) = crate::gxs::create_id::create_signed_message(
        [0x02, 0x02, 0x14, SUBTYPE_PULSE],
        body,
        group_id,
        &thread_id,
        &thread_id,
        Some((&author, &key)),
        publish_key.as_ref(),
        &title,
    )?;
    let t = now();
    let id = hex::encode(msg_id);
    let msg = StoredMsg {
        msg_id: id.to_owned(),
        group_id: group_id.to_string(),
        thread_id: if thread.is_some() { hex::encode(thread_id) } else { String::new() },
        parent_id: if thread.is_some() { hex::encode(thread_id) } else { String::new() },
        orig_msg_id: id.to_owned(),
        author_id: author.to_string(),
        name: title,
        publish_ts: t,
        data,
        meta,
        recv_ts: t,
        status: 1,
        flags: 0,
    };
    if !state.get_service_data().gxs_wire().store_own_message(msg).await {
        return Err("could not store the pulse".into());
    }
    Ok(id)
}

/// p3Wire::createOriginalPulse() / createReplyPulse()
#[post("/createPulse")]
pub async fn create_pulse(state: web::Data<Arc<DataCore>>, params: web::Json<PulseIn>) -> Result<impl Responder> {
    let store = state.get_service_data().gxs_wire();
    let Some(gid) = parse_group_id(&params.group_id) else { return Ok(fail("choose your account")) };
    let Some(group) = store.get_group_meta(&gid).await else { return Ok(fail("unknown account")) };
    if !group.subscribe_flags.contains(SubscribeFlags::ADMIN) {
        return Ok(fail("you can only post with your own account"));
    }
    let text = params.text.trim().to_owned();
    if text.chars().count() > MAX_TEXT {
        return Ok(fail("the pulse is too long"));
    }
    let mut images = vec![];
    for img in params.images.iter().take(4) {
        match picture_from_page(img) {
            Ok(b) if !b.is_empty() => images.push(b),
            Ok(_) => {}
            Err(e) => return Ok(fail(&e)),
        }
    }
    if images.iter().map(|i| i.len()).sum::<usize>() > MAX_PULSE_IMAGES {
        return Ok(fail("the pictures are too big together"));
    }
    let reply_type = match params.reply_type.as_str() {
        "" => 0,
        "reply" => REPLY,
        "republish" => REPUBLISH,
        "like" => LIKE,
        _ => return Ok(fail("unknown reply type")),
    };
    if reply_type == 0 || reply_type == REPLY {
        if text.is_empty() && images.is_empty() {
            return Ok(fail("write something"));
        }
    }

    if reply_type == 0 {
        let pulse = Pulse { text, ptype: ORIGINAL, images, ..Default::default() };
        return Ok(match publish(&state, &gid, group.author_id, &pulse, None).await {
            Ok(id) => web::Json(json!({ "retval": true, "msgId": id })),
            Err(e) => fail(&e),
        });
    }

    // the pulse we answer
    let Some(pgid) = parse_group_id(&params.reply_group_id) else { return Ok(fail("bad pulse")) };
    let Some(parent_group) = store.get_group_meta(&pgid).await else { return Ok(fail("unknown account")) };
    let parent_id = params.reply_msg_id.trim().to_lowercase();
    let Some(parent) = group_pulses(&state, &parent_group).await.into_iter().find(|m| m.id == parent_id && !m.is_ref) else {
        return Ok(fail("the pulse is not here (yet)"));
    };
    // replying needs the parent's group subscribed (the reference goes there)
    if !parent_group.subscribe_flags.intersects(SubscribeFlags::SUBSCRIBED | SubscribeFlags::ADMIN) {
        store.subscribe(&pgid, true).await;
    }
    let response = Pulse {
        text: text.to_owned(),
        ptype: RESPONSE | reply_type,
        images,
        ref_group: parent.group.to_owned(),
        ref_group_name: parent_group.group_name.to_owned(),
        ref_orig: parent.id.to_owned(),
        ref_author: parent.author.to_owned(),
        ref_ts: parent.ts,
        ref_text: parent.pulse.text.to_owned(),
        ref_images: parent.pulse.images.len() as u32,
        ..Default::default()
    };
    let response_id = match publish(&state, &gid, group.author_id, &response, None).await {
        Ok(id) => id,
        Err(e) => return Ok(fail(&e)),
    };
    // the reference in the parent's group, signed by our identity
    let reference = Pulse {
        ptype: REFERENCE | reply_type,
        ref_group: group.group_id.to_string(),
        ref_group_name: group.group_name.to_owned(),
        ref_orig: response_id.to_owned(),
        ref_author: group.author_id.to_string(),
        ref_ts: now(),
        ref_text: response.text.to_owned(),
        ref_images: response.images.len() as u32,
        ..Default::default()
    };
    if let Err(e) = publish(&state, &pgid, group.author_id, &reference, Some(&parent.id)).await {
        log::warn!("[wire] reply {response_id} sent, but its reference failed: {e}");
    }
    Ok(web::Json(json!({ "retval": true, "msgId": response_id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pulse_roundtrip() {
        let p = Pulse {
            text: "hello #wire".into(),
            ptype: RESPONSE | REPLY,
            ref_group: "11".repeat(16),
            ref_group_name: "alice".into(),
            ref_orig: "22".repeat(20),
            ref_author: "33".repeat(16),
            ref_ts: 1234,
            ref_text: "hi".into(),
            ref_images: 1,
            images: vec![vec![1, 2, 3]],
            ..Default::default()
        };
        let mut data = vec![0x02, 0x02, 0x14, SUBTYPE_PULSE];
        let body = pulse_body(&p);
        data.extend(((body.len() + 8) as u32).to_be_bytes());
        data.extend(body);
        let q = parse_pulse(&data).unwrap();
        assert_eq!(q.text, p.text);
        assert_eq!(q.ptype, p.ptype);
        assert_eq!(q.ref_orig, p.ref_orig);
        assert_eq!(q.ref_ts, 1234);
        assert_eq!(q.images, p.images);
    }

    #[test]
    fn tags_and_mentions() {
        assert_eq!(marked_words("Hello #RetroShare and #rust_lang! a#b #", '#'), vec!["retroshare", "rust_lang"]);
        assert_eq!(marked_words("@Alice hi @bob @alice", '@'), vec!["alice", "bob"]);
        assert_eq!(handle_of("Bob the node"), "bobthenode");
    }

    #[test]
    fn group_roundtrip() {
        let data = crate::gxs::create_id::wire_group_item("tag", "Berlin", &[9, 9], &[]);
        let g = parse_group(&data);
        assert_eq!(g.tagline, "tag");
        assert_eq!(g.location, "Berlin");
        assert_eq!(g.headshot, vec![9, 9]);
        assert!(g.masthead.is_empty());
    }
}
