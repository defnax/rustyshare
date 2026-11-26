//! IP filter page (Settings > IP filter), like RetroShare's Network > "IP Filters" tab:
//! settings, banned IPs and ranges, white list, friends' ban lists. See `banlist.rs`.

use std::{net::Ipv4Addr, sync::Arc};

use actix_web::{post, web, Responder, Result};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{banlist, model::DataCore};

fn entry_json(e: &banlist::Entry) -> Value {
    let bits = 32 - 8 * e.masked as u32;
    json!({
        "ip": e.ip.to_string(),
        "masked": e.masked,
        "range": if e.masked == 0 { e.ip.to_string() } else { format!("{}/{bits}", e.ip) },
        "reason": e.reason,
        "level": e.level,
        "ts": e.ts,
        "comment": e.comment,
        "attempts": e.attempts,
    })
}

/// everything the page shows
#[post("/banList")]
pub async fn get_ban_list(state: web::Data<Arc<DataCore>>) -> Result<impl Responder> {
    let Some(mut b) = banlist::store() else { return Ok(web::Json(json!({ "retval": false }))) };
    b.condense();
    let banned: Vec<Value> = b.banned().iter().map(entry_json).collect();
    let white: Vec<Value> = b.whitelist.iter().map(entry_json).collect();
    let sources: Vec<(String, usize, u64)> = b.sources.iter().map(|(p, s)| (p.to_owned(), s.entries.len(), s.last_update)).collect();
    let all_reported = b.set.len();
    let settings = json!({
        "enabled": b.enabled,
        "autoRange": b.auto_range,
        "autoRangeLimit": b.auto_range_limit,
        "fromFriends": b.from_friends,
    });
    drop(b);
    let friends: Vec<Value> = sources
        .into_iter()
        .map(|(peer, n, last)| {
            let name = hex::decode(&peer)
                .ok()
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .and_then(|id| state.get_location_by_id(Arc::new(retroshare_compat::basics::SslId(id))))
                .map(|l| format!("{} ({})", l.get_person().get_name(), l.get_name()))
                .unwrap_or_else(|| peer[..8.min(peer.len())].to_owned());
            json!({ "peer": peer, "name": name, "count": n, "lastUpdate": last })
        })
        .collect();
    Ok(web::Json(json!({
        "retval": true,
        "settings": settings,
        "banned": banned,
        "whitelist": white,
        "friends": friends,
        "reported": all_reported,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsIn {
    enabled: Option<bool>,
    auto_range: Option<bool>,
    auto_range_limit: Option<u32>,
    from_friends: Option<bool>,
}

/// enableIPFiltering(), enableAutoRange(), setAutoRangeLimit(), enableIPsFromFriends()
#[post("/banListSettings")]
pub async fn set_ban_list_settings(params: web::Json<SettingsIn>) -> Result<impl Responder> {
    let Some(mut b) = banlist::store() else { return Ok(web::Json(json!({ "retval": false }))) };
    if let Some(v) = params.enabled {
        b.enabled = v;
    }
    if let Some(v) = params.auto_range {
        b.auto_range = v;
    }
    if let Some(v) = params.auto_range_limit {
        b.auto_range_limit = v.clamp(1, 255);
    }
    if let Some(v) = params.from_friends {
        b.from_friends = v;
    }
    b.condense();
    b.save();
    Ok(web::Json(json!({ "retval": true })))
}

#[derive(Deserialize)]
pub struct RangeIn {
    ip: String,
    /// 0 = single IP, 1 = /24, 2 = /16
    #[serde(default)]
    masked: u8,
    /// 2 = black list, 3 = white list
    list: u32,
    #[serde(default)]
    comment: String,
}

/// addIpRange()
#[post("/banListAdd")]
pub async fn ban_list_add(params: web::Json<RangeIn>) -> Result<impl Responder> {
    let Ok(ip) = params.ip.trim().parse::<Ipv4Addr>() else {
        return Ok(web::Json(json!({ "retval": false, "errorMessage": "not an IPv4 address (like 1.2.3.4)" })));
    };
    let Some(mut b) = banlist::store() else { return Ok(web::Json(json!({ "retval": false }))) };
    Ok(web::Json(match b.add_range(ip, params.masked, params.list, &params.comment) {
        Ok(()) => json!({ "retval": true }),
        Err(e) => json!({ "retval": false, "errorMessage": e }),
    }))
}

/// removeIpRange()
#[post("/banListRemove")]
pub async fn ban_list_remove(params: web::Json<RangeIn>) -> Result<impl Responder> {
    let Ok(ip) = params.ip.trim().parse::<Ipv4Addr>() else { return Ok(web::Json(json!({ "retval": false }))) };
    let Some(mut b) = banlist::store() else { return Ok(web::Json(json!({ "retval": false }))) };
    Ok(web::Json(json!({ "retval": b.remove_range(ip, params.masked, params.list) })))
}
