//! rsGxsCircles JSON API, like libretroshare's `retroshare/rsgxscircles.h` (p3GxsCircles):
//! circles, their members, creating and editing circles, asking to join and leaving.
//!
//! - a circle is a GXS group (`RsGxsCircleGroupItem`, sub type 0x02): the identities its
//!   owner invited (TLV gxs id set 0x1025), signed by the owner identity
//! - an invited identity joins by posting a membership request in the circle group
//!   (`RsGxsCircleSubscriptionRequestItem`, sub type 0x04: u32 time, u32 time out,
//!   u8 type 1 = join, 2 = leave), author signed; its thread id is
//!   sha1(circle id | identity id), so every identity has one thread per circle
//! - members are the invited identities whose latest request is "join"; identities that
//!   asked without being invited are listed for the owner, who can invite them
//!
//! Self-restricted circles (only members see the circle) and forums, channels and boards
//! restricted to a circle need their data encrypted for the members: not yet.

use std::{collections::HashMap, sync::Arc};

use actix_web::{post, web, Responder, Result};
use retroshare_compat::{
    basics::{GxsGroupId, GxsId},
    gxs::sqlite::{
        database::StoredMsg,
        types::{GxsCircleType, GxsGroup, SubscribeFlags},
    },
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::model::DataCore;

const SUBTYPE_REQUEST: u8 = 0x04;
/// RsGxsCircleSubscriptionType
const REQ_JOIN: u8 = 0x01;
const REQ_LEAVE: u8 = 0x02;
const TLV_TYPE_GXSIDSET: u16 = 0x1025;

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

/// the invited identities of a circle group (`RsGxsCircleGroupItem::gxsIdSet`)
fn invited_of(data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let mut pos = 8; // RsItem header
    while pos + 6 <= data.len() {
        let ty = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u32::from_be_bytes([data[pos + 2], data[pos + 3], data[pos + 4], data[pos + 5]]) as usize;
        if len < 6 || pos + len > data.len() {
            break;
        }
        if ty == TLV_TYPE_GXSIDSET {
            out.extend(data[pos + 6..pos + len].chunks_exact(16).map(hex::encode));
        }
        pos += len;
    }
    out
}

/// a membership request: (time, join?)
fn parse_request(data: &[u8]) -> Option<(u32, u8)> {
    if data.get(..4)? != &[0x02, 0x02, 0x18, SUBTYPE_REQUEST][..] {
        return None;
    }
    let ts = u32::from_be_bytes(data.get(8..12)?.try_into().ok()?);
    Some((ts, *data.get(16)?))
}

/// our identities (hex) with their names
async fn own_ids(state: &DataCore) -> HashMap<String, String> {
    state
        .get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .into_iter()
        .filter(|g| g.subscribe_flags.contains(SubscribeFlags::ADMIN))
        .map(|g| (g.group_id.to_string(), g.group_name))
        .collect()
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

/// the latest request of every identity in a circle (signatures checked once, like the
/// other services: unchecked messages are not passed on to friends)
async fn requests(state: &DataCore, circle: &GxsGroupId) -> HashMap<String, (u32, u8)> {
    let store = state.get_service_data().gxs_circles();
    let ids = state.get_service_data().gxs_id();
    let mut latest: HashMap<String, (u32, u8)> = HashMap::new();
    let mut status = vec![];
    for m in store.get_messages(circle).await {
        let Some((ts, ty)) = parse_request(&m.data) else { continue };
        if m.status & 1 == 0 {
            let Some(author) = parse_gxs_id(&m.author_id) else { continue };
            match ids.get_pub_keys_by_id(&author).await {
                Some(key) => match crate::gxs::create_id::verify_msg_author_signature(&m.meta, &m.data, &key) {
                    Ok(true) => status.push((m.msg_id.to_owned(), 1)),
                    _ => {
                        status.push((m.msg_id.to_owned(), -1));
                        continue;
                    }
                },
                None => continue, // the identity is asked from friends
            }
        }
        let e = latest.entry(m.author_id.to_owned()).or_insert((0, 0));
        if ts >= e.0 {
            *e = (ts, ty);
        }
    }
    if !status.is_empty() {
        store.set_message_status(status).await;
    }
    latest
}

fn circle_kind(g: &GxsGroup) -> &'static str {
    match g.circle_type {
        GxsCircleType::External if g.circle_id.to_string() == g.group_id.to_string() => "self",
        GxsCircleType::External => "restricted",
        GxsCircleType::Local => "local",
        GxsCircleType::NodesGroup => "nodes",
        _ => "public",
    }
}

/// all circles with the place of our identities in them
#[post("/getCirclesSummaries")]
pub async fn get_circles_summaries(state: web::Data<Arc<DataCore>>) -> Result<impl Responder> {
    let store = state.get_service_data().gxs_circles();
    let own = own_ids(&state).await;
    let names = id_names(&state).await;
    let mut list = vec![];
    for g in store.get_group_meta_all().await {
        let Some(full) = store.get_group_with_data(&g.group_id).await else { continue };
        let invited = invited_of(&full.get_blobs().nxs_data);
        let subscribed = g.subscribe_flags.contains(SubscribeFlags::SUBSCRIBED);
        let reqs = if subscribed { requests(&state, &g.group_id).await } else { HashMap::new() };
        let joined = |id: &str| reqs.get(id).map(|r| r.1 == REQ_JOIN).unwrap_or(false);
        let members = invited.iter().filter(|id| joined(id.as_str())).count();
        let my_invites: Vec<&String> = invited.iter().filter(|id| own.contains_key(id.as_str())).collect();
        let my_member: Vec<&String> = my_invites.iter().copied().filter(|id| joined(id.as_str())).collect();
        let author = g.author_id.to_string();
        list.push(json!({
            "id": g.group_id.to_string(),
            "name": g.group_name,
            "kind": circle_kind(&g),
            "own": g.subscribe_flags.contains(SubscribeFlags::ADMIN),
            "subscribed": subscribed,
            "author": author,
            "authorName": names.get(&author).cloned().unwrap_or_default(),
            "invited": invited.len(),
            "members": members,
            "myInvites": my_invites,
            "myMember": my_member,
            "created": g.publish_ts,
        }));
    }
    Ok(web::Json(json!({ "retval": true, "circles": list })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircleIn {
    circle_id: String,
}

/// invited identities and requests of one circle
#[post("/getCircleDetails")]
pub async fn get_circle_details(state: web::Data<Arc<DataCore>>, params: web::Json<CircleIn>) -> Result<impl Responder> {
    let Some(gid) = parse_group_id(&params.circle_id) else { return Ok(fail("bad circle id")) };
    let store = state.get_service_data().gxs_circles();
    let Some(g) = store.get_group_with_data(&gid).await else { return Ok(fail("unknown circle")) };
    let invited = invited_of(&g.get_blobs().nxs_data);
    let reqs = requests(&state, &gid).await;
    let names = id_names(&state).await;
    let own = own_ids(&state).await;
    let entry = |id: &String, invited: bool| {
        let req = reqs.get(id);
        json!({
            "id": id,
            "name": names.get(id).cloned().unwrap_or_default(),
            "invited": invited,
            // RsGxsCircleMembershipStatus: in admin list + subscribed
            "joined": req.map(|r| r.1 == REQ_JOIN).unwrap_or(false),
            "left": req.map(|r| r.1 == REQ_LEAVE).unwrap_or(false),
            "requestTs": req.map(|r| r.0).unwrap_or(0),
            "own": own.contains_key(id),
        })
    };
    let mut people: Vec<Value> = invited.iter().map(|id| entry(id, true)).collect();
    // asked to join without being invited
    for (id, r) in &reqs {
        if r.1 == REQ_JOIN && !invited.contains(id) {
            people.push(entry(id, false));
        }
    }
    let author = g.author_id.to_string();
    Ok(web::Json(json!({
        "retval": true,
        "id": g.group_id.to_string(),
        "name": g.group_name,
        "kind": circle_kind(&g),
        "own": g.subscribe_flags.contains(SubscribeFlags::ADMIN),
        "subscribed": g.subscribe_flags.contains(SubscribeFlags::SUBSCRIBED),
        "author": author,
        "authorName": names.get(&author).cloned().unwrap_or_default(),
        "created": g.publish_ts,
        "people": people,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIn {
    circle_name: String,
    /// "public" (everyone sees the circle) or "self" (only members, needs encryption)
    #[serde(default)]
    circle_type: String,
    author_id: String,
    #[serde(default)]
    gxs_id_members: Vec<String>,
}

fn member_ids(list: &[String]) -> Vec<[u8; 16]> {
    let mut out: Vec<[u8; 16]> = list
        .iter()
        .filter_map(|id| hex::decode(id.trim()).ok())
        .filter_map(|b| <[u8; 16]>::try_from(b).ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// p3GxsCircles::createCircle()
#[post("/createCircle")]
pub async fn create_circle(state: web::Data<Arc<DataCore>>, params: web::Json<CreateIn>) -> Result<impl Responder> {
    let name = params.circle_name.trim();
    if name.is_empty() {
        return Ok(fail("the circle needs a name"));
    }
    if params.circle_type == "self" {
        return Ok(fail("self-restricted circles are not supported yet"));
    }
    let Some(author) = parse_gxs_id(&params.author_id) else { return Ok(fail("choose one of your identities as owner")) };
    let Some(key) = state.get_service_data().gxs_id().get_priv_keys_by_id(&author).await else {
        return Ok(fail("that is not one of your identities"));
    };
    let members = member_ids(&params.gxs_id_members);
    let group = match crate::gxs::create_id::create_circle(name, (&author, &key), &members, false) {
        Ok(g) => g,
        Err(e) => return Ok(fail(&e)),
    };
    let id = group.group_id.to_string();
    if state.get_service_data().gxs_circles().store_new_group(group).await.is_none() {
        return Ok(fail("could not store the circle"));
    }
    log::info!("[circles] created circle {name:?} ({id}) with {} invited", members.len());
    Ok(web::Json(json!({ "retval": true, "circleId": id })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditIn {
    circle_id: String,
    #[serde(default)]
    circle_name: String,
    gxs_id_members: Vec<String>,
}

/// p3GxsCircles::editCircle(): name and invited identities of one of our circles
#[post("/editCircle")]
pub async fn edit_circle(state: web::Data<Arc<DataCore>>, params: web::Json<EditIn>) -> Result<impl Responder> {
    let Some(gid) = parse_group_id(&params.circle_id) else { return Ok(fail("bad circle id")) };
    let store = state.get_service_data().gxs_circles();
    let Some(old) = store.get_group_with_data(&gid).await else { return Ok(fail("unknown circle")) };
    if !old.subscribe_flags.contains(SubscribeFlags::ADMIN) {
        return Ok(fail("only the owner can change a circle"));
    }
    let Some(key) = state.get_service_data().gxs_id().get_priv_keys_by_id(&old.author_id).await else {
        return Ok(fail("the owner identity of the circle is missing"));
    };
    let name = if params.circle_name.trim().is_empty() { old.group_name.to_owned() } else { params.circle_name.trim().to_owned() };
    let members = member_ids(&params.gxs_id_members);
    let group = match crate::gxs::create_id::update_circle(&old, &name, (&old.author_id, &key), &members) {
        Ok(g) => g,
        Err(e) => return Ok(fail(&e)),
    };
    if store.store_new_group(group).await.is_none() {
        return Ok(fail("could not store the circle"));
    }
    Ok(web::Json(json!({ "retval": true })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipIn {
    own_gxs_id: String,
    circle_id: String,
}

/// p3GxsCircles::pushCircleMembershipRequest()
async fn membership(state: &DataCore, params: &MembershipIn, ty: u8) -> web::Json<Value> {
    let Some(gid) = parse_group_id(&params.circle_id) else { return fail("bad circle id") };
    let Some(own) = parse_gxs_id(&params.own_gxs_id) else { return fail("bad identity id") };
    let Some(key) = state.get_service_data().gxs_id().get_priv_keys_by_id(&own).await else {
        return fail("that is not one of your identities");
    };
    let store = state.get_service_data().gxs_circles();
    let Some(group) = store.get_group_meta(&gid).await else { return fail("unknown circle") };
    // even leaving needs the group subscribed, to publish the message in it
    if !group.subscribe_flags.contains(SubscribeFlags::SUBSCRIBED) {
        store.subscribe(&gid, true).await;
    }
    let ts = now() as u32;
    let mut body = ts.to_be_bytes().to_vec();
    body.extend(0u32.to_be_bytes()); // time out: never
    body.push(ty);
    let mut thread_src = hex::decode(params.circle_id.trim()).unwrap_or_default();
    thread_src.extend(hex::decode(params.own_gxs_id.trim()).unwrap_or_default());
    let thread_id: [u8; 20] = openssl::sha::sha1(&thread_src);
    let (msg_id, data, meta) = match crate::gxs::create_id::create_signed_message(
        [0x02, 0x02, 0x18, SUBTYPE_REQUEST],
        body,
        &gid,
        &thread_id,
        &[0u8; 20],
        Some((&own, &key)),
        None,
        "",
    ) {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let t = now();
    let msg = StoredMsg {
        msg_id: hex::encode(msg_id),
        group_id: params.circle_id.trim().to_lowercase(),
        thread_id: hex::encode(thread_id),
        parent_id: String::new(),
        orig_msg_id: hex::encode(msg_id),
        author_id: own.to_string(),
        name: String::new(),
        publish_ts: t,
        data,
        meta,
        recv_ts: t,
        status: 1,
        flags: 0,
    };
    if !store.store_own_message(msg).await {
        return fail("could not store the request");
    }
    web::Json(json!({ "retval": true }))
}

#[post("/requestCircleMembership")]
pub async fn request_circle_membership(state: web::Data<Arc<DataCore>>, params: web::Json<MembershipIn>) -> Result<impl Responder> {
    Ok(membership(&state, &*params, REQ_JOIN).await)
}

#[post("/cancelCircleMembership")]
pub async fn cancel_circle_membership(state: web::Data<Arc<DataCore>>, params: web::Json<MembershipIn>) -> Result<impl Responder> {
    Ok(membership(&state, &*params, REQ_LEAVE).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invited_list() {
        let data = crate::gxs::create_id::circle_group_item(&[], &[[1; 16], [2; 16]]);
        assert_eq!(invited_of(&data), vec![hex::encode([1u8; 16]), hex::encode([2u8; 16])]);
    }
}
