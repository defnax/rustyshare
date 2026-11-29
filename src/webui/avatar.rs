//! Node avatars for the page (see `avatar.rs`): your own picture, which friends get
//! through the chat service, and the pictures of your friends' nodes.

use std::sync::Arc;

use actix_web::{get, post, web, HttpResponse, Responder, Result};
use serde::Deserialize;
use serde_json::json;

use crate::model::DataCore;

/// {own: version or 0, peers: {ssl id: version}}; the pictures come from
/// GET /rustyshare/nodeAvatar/<ssl id or "own">?v=<version>
#[post("/avatars")]
pub async fn avatars() -> Result<impl Responder> {
    let (own, peers) = match crate::avatar::store() {
        Some(a) => (a.own().map(|p| p.ts).unwrap_or(0), a.versions()),
        None => (0, Default::default()),
    };
    Ok(web::Json(json!({ "retval": true, "own": own, "peers": peers })))
}

#[get("/nodeAvatar/{id}")]
pub async fn node_avatar(path: web::Path<String>) -> HttpResponse {
    let id = path.into_inner().to_lowercase();
    let pic = crate::avatar::store()
        .and_then(|a| if id == "own" { a.own().cloned() } else { a.peer(&id).cloned() })
        .map(|p| p.bytes())
        .unwrap_or_default();
    if pic.is_empty() {
        return HttpResponse::NotFound().finish();
    }
    let mime = match pic.as_slice() {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [b'G', b'I', b'F', ..] => "image/gif",
        _ => "image/jpeg",
    };
    HttpResponse::Ok()
        .content_type(mime)
        .insert_header(("Cache-Control", "max-age=86400"))
        .body(pic)
}

#[derive(Deserialize)]
pub struct SetIn {
    /// data URL, "" removes it
    avatar: String,
}

/// rsMsgs::setOwnNodeAvatarData(): also tells all connected friends (RsChatAvatarInfoItem)
#[post("/setOwnAvatar")]
pub async fn set_own_avatar(state: web::Data<Arc<DataCore>>, params: web::Json<SetIn>) -> Result<impl Responder> {
    let pic = match super::channels::picture_from_page(&params.avatar) {
        Ok(p) => p,
        Err(e) => return Ok(web::Json(json!({ "retval": false, "errorMessage": e }))),
    };
    let res = match crate::avatar::store() {
        Some(mut a) => a.set_own(&pic),
        None => Err("avatars are not loaded".to_string()),
    };
    Ok(web::Json(match res {
        Ok(ts) => {
            if !pic.is_empty() {
                state.try_send_to_peer(crate::avatar::info_packet(None, ts)).await;
            }
            log::info!("own avatar {}", if pic.is_empty() { "removed" } else { "set" });
            json!({ "retval": true, "version": ts })
        }
        Err(e) => json!({ "retval": false, "errorMessage": e }),
    }))
}
