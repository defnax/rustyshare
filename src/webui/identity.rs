use std::{collections::HashMap, sync::Arc};

use actix_web::{
    post,
    web::{self},
    Responder, Result,
};
use retroshare_compat::{
    basics::{GxsGroupId, GxsId, GxsIdHex, PgpIdHex},
    gxs::sqlite::types::{GroupFlags, SubscribeFlags},
    webui::identity::{GxsGroupMeta, IdentityDetails},
};
use serde::Serialize;

use crate::{gen_webui_param_type, gen_webui_return_type, model::DataCore};

// rsIdentity/getIdentitiesSummaries
#[derive(Serialize)]
pub struct IdentitiesSummaries {
    retval: bool,
    ids: Vec<GxsGroupMeta>,
}
#[post("/getIdentitiesSummaries")]
pub async fn rs_identity_get_identities_summaries(
    state: web::Data<Arc<DataCore>>,
) -> Result<impl Responder> {
    let ids = state
        .get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .into_iter()
        .map(|entry| entry.into())
        .collect();
    Ok(web::Json(IdentitiesSummaries { retval: true, ids }))
}

// rsIdentity/getOwnSignedIds
// /**
//  * @brief Get own signed ids
//  * @jsonapi{development}
//  * @param[out] ids storage for the ids
//  * @return false on error, true otherwise
//  */
//  virtual bool getOwnSignedIds(std::vector<RsGxsId>& ids) = 0;
gen_webui_return_type!(GetOwnSignedIds, ids, Vec<GxsIdHex>);
#[post("/getOwnSignedIds")]
pub async fn rs_identity_get_own_signed_ids(
    state: web::Data<Arc<DataCore>>,
) -> Result<impl Responder> {
    let ids = state
        .get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .iter()
        .filter_map(|entry| {
            // FIXME, see below
            // FLAG_AUTHOR_AUTHENTICATION_GPG   0x00000100
            // GROUP_SUBSCRIBE_ADMIN            0x01
            // if (entry.group_flags & 0x100) > 0 && (entry.subscribe_flags & 0x1) > 0 {
            if entry.group_flags.contains(GroupFlags::REALID)
                && entry.subscribe_flags.contains(SubscribeFlags::ADMIN)
            {
                Some(entry.group_id.to_owned())
            } else {
                None
            }
        })
        .map(|id| Into::<GxsId>::into(id.to_vec()).into())
        .collect();

    Ok(web::Json(GetOwnSignedIds { retval: true, ids }))
}

// rsIdentity/getOwnPseudonimousIds
// /**
//  * @brief Get own pseudonimous (unsigned) ids
//  * @jsonapi{development}
//  * @param[out] ids storage for the ids
//  * @return false on error, true otherwise
//  */
//  virtual bool getOwnPseudonimousIds(std::vector<RsGxsId>& ids) = 0;
#[post("/getOwnPseudonimousIds")]
pub async fn rs_identity_get_own_pseudonymous_ids(
    state: web::Data<Arc<DataCore>>,
) -> Result<impl Responder> {
    let ids = state
        .get_service_data()
        .gxs_id()
        .get_group_meta_all()
        .await
        .iter()
        .filter_map(|entry| {
            // FIXME this is the old code
            // >>>>>
            // FLAG_AUTHOR_AUTHENTICATION_GPG   0x00000100
            // GROUP_SUBSCRIBE_ADMIN            0x01
            // if (entry.group_flags & 0x100) == 0 && (entry.subscribe_flags & 0x1) > 0 {
            // <<<<<<
            //
            // which doesn't make any sense ... FLAG_AUTHOR_AUTHENTICATION_GPG is
            if !entry.group_flags.contains(GroupFlags::REALID)
                && entry.subscribe_flags.contains(SubscribeFlags::ADMIN)
            {
                Some(entry.group_id.to_owned())
            } else {
                None
            }
        })
        .map(|id| Into::<GxsId>::into(id.to_vec()).into())
        .collect();

    Ok(web::Json(GetOwnSignedIds { retval: true, ids }))
}

// rsIdentity/getIdDetails
// /**
//  * @brief Get identity details, from the cache
//  * @jsonapi{development}
//  * @param[in] id Id of the identity
//  * @param[out] details Storage for the identity details
//  * @return false on error, true otherwise
//  */
//  virtual bool getIdDetails(const RsGxsId& id, RsIdentityDetails& details) = 0;
gen_webui_param_type!(GetIdDetailsIn, id: GxsIdHex);
gen_webui_return_type!(GetIdDetails, details, IdentityDetails);
#[post("/getIdDetails")]
pub async fn rs_identity_get_id_details(
    state: web::Data<Arc<DataCore>>,
    id: web::Json<GetIdDetailsIn>,
) -> Result<impl Responder> {
    // let meta = state.get_service_data().gxs_id().get_group_meta_all().await;
    // let details = meta
    //     .iter()
    //     .find(|entry| entry.group_id.to_vec() == id.id.to_vec())
    //     .unwrap()
    //     .to_owned();
    let details = state
        .get_service_data()
        .gxs_id()
        .get_group_meta(&GxsGroupId::from(id.id.0))
        .await
        .unwrap();
    let details = IdentityDetails {
        id: Into::<GxsId>::into(details.group_id.to_vec()).into(),
        nickname: details.group_name.to_owned(),
        flags: details.group_flags,
        pgp_id: PgpIdHex::default(),
        reputation: (),
        avatar: vec![],
        publish_ts: details.publish_ts.into(),
        last_usage_ts: details.last_post.into(), // FIXME
        use_cases: HashMap::new(),
    };

    Ok(web::Json(GetIdDetails {
        retval: true,
        details,
    }))
}

// rsIdentity/getIdentityInfo (rustyshare specific): details of one identity for the
// Identities page, incl. the profile (PGP key) a signed identity belongs to if we know it
#[derive(serde::Deserialize)]
pub struct IdentityInfoIn {
    id: String,
}
#[derive(Serialize, Default)]
pub struct IdentityInfo {
    id: String,
    name: String,
    /// signed by (linked to) a PGP profile
    signed: bool,
    /// one of our own identities
    own: bool,
    /// unix seconds
    created: i64,
    /// PGP id / name of the owner, empty if unknown (not a friend) or anonymous
    owner_pgp_id: String,
    owner_name: String,
    /// location we received it from
    received_from: String,
}
#[derive(Serialize)]
pub struct IdentityInfoOut {
    retval: bool,
    info: IdentityInfo,
}
#[post("/getIdentityInfo")]
pub async fn rs_identity_get_identity_info(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<IdentityInfoIn>,
) -> Result<impl Responder> {
    let group_id = match hex::decode(params.id.trim()) {
        Ok(bytes) if bytes.len() == 16 => GxsGroupId::from(bytes),
        _ => {
            return Ok(web::Json(IdentityInfoOut { retval: false, info: IdentityInfo::default() }))
        }
    };
    let group = match state.get_service_data().gxs_id().get_group_with_data(&group_id).await {
        Some(g) => g,
        None => {
            return Ok(web::Json(IdentityInfoOut { retval: false, info: IdentityInfo::default() }))
        }
    };

    let signed = group.group_flags.contains(GroupFlags::REALID);
    let mut info = IdentityInfo {
        id: params.id.trim().to_lowercase(),
        name: group.group_name.to_owned(),
        signed,
        own: group.subscribe_flags.contains(SubscribeFlags::ADMIN),
        created: group.publish_ts,
        received_from: if group.originator == Default::default() {
            String::new()
        } else {
            group.originator.to_string()
        },
        ..Default::default()
    };

    // owner of a signed identity, like p3IdService: the identity data starts with
    // SHA1(identity id as lower case hex || PGP fingerprint); try the keys we know
    if signed {
        let data = group.get_blobs().nxs_data;
        if let Some(hash) = data.get(8..28) {
            for person in state.get_persons() {
                let mut input = info.id.as_bytes().to_vec();
                input.extend(person.get_pgp().fingerprint().as_bytes());
                if openssl::sha::sha1(&input) == hash {
                    info.owner_pgp_id = person.get_pgp_id().to_string();
                    info.owner_name = person.get_name().to_owned();
                    break;
                }
            }
        }
    }

    Ok(web::Json(IdentityInfoOut { retval: true, info }))
}

// rsIdentity/createIdentity
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIdentityIn {
    name: String,
    #[serde(default)]
    pseudonimous: bool,
    #[serde(default)]
    pgp_password: String,
    /// the avatar as data URL (empty: none)
    #[serde(default)]
    avatar: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIdentityOut {
    retval: bool,
    id: String,
    error_message: String,
}
#[post("/createIdentity")]
pub async fn rs_identity_create_identity(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<CreateIdentityIn>,
) -> Result<impl Responder> {
    let params = params.into_inner();

    let result: std::result::Result<String, String> = async {
        // signed identities need our secret PGP key
        let pgp_secret = if params.pseudonimous {
            None
        } else {
            let own = state.get_own_person();
            let mut keys = retroshare_compat::keyring::Keyring::new();
            keys.parse(state.get_base_dir());
            Some(
                keys.get_key_by_id_bytes(own.get_pgp_id(), true)
                    .ok_or("own secret PGP key not found in the keyring")?
                    .clone(),
            )
        };

        let avatar = super::channels::picture_from_page(&params.avatar)?;
        let name = params.name.clone();
        let password = params.pgp_password.clone();
        // RSA key generation takes a moment, don't block the web server
        let group = tokio::task::spawn_blocking(move || {
            crate::gxs::create_id::create_identity(
                &name,
                pgp_secret.as_ref().map(|cert| (cert, password.as_str())),
                &avatar,
            )
        })
        .await
        .map_err(|e| e.to_string())??;

        let id = group.group_id.to_string();
        match state.get_service_data().gxs_id().store_new_group(group).await {
            Some(_) => Ok(id),
            None => Err("the identity was created but could not be stored".to_string()),
        }
    }
    .await;

    Ok(web::Json(match result {
        Ok(id) => {
            log::info!("created identity {} ({id})", params.name);
            CreateIdentityOut {
                retval: true,
                id,
                error_message: String::new(),
            }
        }
        Err(err) => CreateIdentityOut {
            retval: false,
            id: String::new(),
            error_message: err,
        },
    }))
}

// rsIdentity/setAsRegularContact {id, b}, like p3IdService::setAsRegularContact()
#[derive(serde::Deserialize)]
pub struct SetContactIn {
    id: String,
    b: bool,
}
#[post("/setAsRegularContact")]
pub async fn rs_identity_set_as_regular_contact(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<SetContactIn>,
) -> Result<impl Responder> {
    let id = params.id.trim().to_lowercase();
    let ok = id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit());
    if ok {
        state.set_regular_contact(&id, params.b);
        log::info!("identity {id} {} contacts", if params.b { "added to" } else { "removed from" });
    }
    Ok(web::Json(serde_json::json!({ "retval": ok })))
}

// rsIdentity/isARegularContact {id}
#[derive(serde::Deserialize)]
pub struct IsContactIn {
    id: String,
}
#[post("/isARegularContact")]
pub async fn rs_identity_is_a_regular_contact(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<IsContactIn>,
) -> Result<impl Responder> {
    let id = params.id.trim().to_lowercase();
    let retval = state.regular_contacts().await.contains(&id);
    Ok(web::Json(serde_json::json!({ "retval": retval })))
}

// rsIdentity/getRegularContacts (rustyshare): ids of all contacts
#[post("/getRegularContacts")]
pub async fn rs_identity_get_regular_contacts(
    state: web::Data<Arc<DataCore>>,
) -> Result<impl Responder> {
    let ids = state.regular_contacts().await;
    Ok(web::Json(serde_json::json!({ "retval": true, "ids": ids })))
}

// rsIdentity/exportIdentityLink {id}: the identity as RetroShare's identity link, so it can
// be imported by hand on a RetroShare node. Like RsGenExchange::exportGroupBase64() the
// data is the serialised RsNxsGrp (service 0x0211) in Radix64; `link` is the GUI's
// clickable retroshare://identity?gxsid=..&name=..&groupdata=.. (paste it into a chat or
// mail there and click it), `url` the libretroshare format of rsIdentity/importIdentityLink.
#[post("/exportIdentityLink")]
pub async fn rs_identity_export_identity_link(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<IdentityInfoIn>,
) -> Result<impl Responder> {
    let fail = |e: &str| Ok(web::Json(serde_json::json!({ "retval": false, "errorMessage": e })));
    let id = params.id.trim().to_lowercase();
    let group_id = match hex::decode(&id) {
        Ok(bytes) if bytes.len() == 16 => GxsGroupId::from(bytes),
        _ => return fail("invalid identity id"),
    };
    let group = match state.get_service_data().gxs_id().get_group_with_data(&group_id).await {
        Some(g) => g,
        None => return fail("identity not found"),
    };
    let name = group.group_name.to_owned();
    let item: retroshare_compat::gxs::NxsGrp<{ retroshare_compat::services::SERVICE_GXS_GXSID }> =
        group.into();
    let payload = retroshare_compat::serde::to_retroshare_wire(&item);
    // RsItem header: version 2, service 0x0211, subtype 0x04 (RsNxsGrp), size incl. header
    let service = retroshare_compat::services::SERVICE_GXS_GXSID.to_be_bytes();
    let mut data = vec![0x02, service[0], service[1], 0x04];
    data.extend(((payload.len() + 8) as u32).to_be_bytes());
    data.extend(payload);
    let radix = base64::encode(&data);

    // like QUrl::toPercentEncoding() / RsUrl::UrlEncode(): keep only unreserved characters
    fn pct(s: &str) -> String {
        s.bytes()
            .map(|c| {
                if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
                    (c as char).to_string()
                } else {
                    format!("%{c:02X}")
                }
            })
            .collect()
    }
    let link = format!(
        "retroshare://identity?gxsid={id}&name={}&groupdata={}",
        pct(&name),
        pct(&radix)
    );
    let url = format!(
        "retroshare:///identities?identityData={}&identityId={id}&identityName={}",
        pct(&radix),
        pct(&name)
    );
    Ok(web::Json(serde_json::json!({
        "retval": true, "link": link, "url": url, "radix": radix, "name": name
    })))
}

// --- avatars -------------------------------------------------------------------------

/// Avatar pictures of all identities: id -> (publish time of the version we read,
/// picture, empty if none). Read again when an identity gets a new version.
static AVATARS: std::sync::Mutex<std::collections::BTreeMap<String, (i64, Arc<Vec<u8>>)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Ids (with the publish time, for the browser cache) of the identities with an avatar.
async fn avatar_ids(state: &DataCore) -> std::collections::BTreeMap<String, i64> {
    static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let store = state.get_service_data().gxs_id();
    let metas: Vec<(String, i64)> = store
        .get_group_meta_all()
        .await
        .iter()
        .map(|g| (g.group_id.to_string(), g.publish_ts))
        .collect();
    let need: Vec<String> = {
        let cache = AVATARS.lock().expect("lock poisoned");
        metas
            .iter()
            .filter(|(id, ts)| cache.get(id).map(|c| c.0) != Some(*ts))
            .map(|(id, _)| id.to_owned())
            .collect()
    };
    // one lookup at a time; meanwhile the known pictures are used
    if !need.is_empty() && !RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        let pics = store.identity_avatars(need).await;
        RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(pics) = pics {
            let ts: HashMap<&String, i64> = metas.iter().map(|(id, ts)| (id, *ts)).collect();
            let mut cache = AVATARS.lock().expect("lock poisoned");
            for (id, pic) in pics {
                let t = ts.get(&id).copied().unwrap_or_default();
                cache.insert(id, (t, Arc::new(pic)));
            }
        }
    }
    let cache = AVATARS.lock().expect("lock poisoned");
    cache
        .iter()
        .filter(|(_, (_, pic))| !pic.is_empty())
        .map(|(id, (ts, _))| (id.to_owned(), *ts))
        .collect()
}

// rsIdentity/getAvatarIds (rustyshare): {ids: {id: version}} of the identities with an
// avatar; the pictures come from GET /rustyshare/idAvatar/<id>
#[post("/getAvatarIds")]
pub async fn rs_identity_get_avatar_ids(state: web::Data<Arc<DataCore>>) -> Result<impl Responder> {
    let ids = avatar_ids(&state).await;
    Ok(web::Json(serde_json::json!({ "retval": true, "ids": ids })))
}

/// GET /rustyshare/idAvatar/<id>: the avatar picture of an identity (404 if none)
#[actix_web::get("/idAvatar/{id}")]
pub async fn rustyshare_id_avatar(
    state: web::Data<Arc<DataCore>>,
    path: web::Path<String>,
) -> actix_web::HttpResponse {
    let id = path.into_inner().trim().to_lowercase();
    let cached = AVATARS.lock().expect("lock poisoned").get(&id).map(|c| c.1.clone());
    let pic = match cached {
        Some(pic) => pic,
        None => {
            let pic = match hex::decode(&id) {
                Ok(bytes) if bytes.len() == 16 => state
                    .get_service_data()
                    .gxs_id()
                    .get_group_with_data(&GxsGroupId::from(bytes))
                    .await
                    .and_then(|g| crate::gxs::create_id::parse_id_group_item(&g.get_blobs().nxs_data))
                    .map(|(_, _, pic)| pic)
                    .unwrap_or_default(),
                _ => vec![],
            };
            Arc::new(pic)
        }
    };
    if pic.is_empty() {
        return actix_web::HttpResponse::NotFound().finish();
    }
    let mime = match pic.as_slice() {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [b'G', b'I', b'F', ..] => "image/gif",
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => "image/webp",
        _ => "image/jpeg",
    };
    actix_web::HttpResponse::Ok()
        .content_type(mime)
        // the page asks with ?v=<version>, a new version has a new URL
        .insert_header(("Cache-Control", "max-age=86400"))
        .body(pic.as_ref().clone())
}

// rsIdentity/updateIdentity {id, name, avatar}, like p3IdService::updateIdentity():
// a new version of one of our identities; avatar = data URL, "" removes it, missing
// keeps it
#[derive(serde::Deserialize)]
pub struct UpdateIdentityIn {
    id: String,
    name: String,
    avatar: Option<String>,
}
#[post("/updateIdentity")]
pub async fn rs_identity_update_identity(
    state: web::Data<Arc<DataCore>>,
    params: web::Json<UpdateIdentityIn>,
) -> Result<impl Responder> {
    let params = params.into_inner();
    let result: std::result::Result<(), String> = async {
        let id = params.id.trim().to_lowercase();
        let group_id = match hex::decode(&id) {
            Ok(bytes) if bytes.len() == 16 => GxsGroupId::from(bytes),
            _ => return Err("invalid identity id".to_string()),
        };
        let store = state.get_service_data().gxs_id();
        let old = store.get_group_with_data(&group_id).await.ok_or("identity not found")?;
        if !old.subscribe_flags.contains(SubscribeFlags::ADMIN) {
            return Err("this is not one of your identities".into());
        }
        let avatar = match &params.avatar {
            Some(page) => super::channels::picture_from_page(page)?,
            None => crate::gxs::create_id::parse_id_group_item(&old.get_blobs().nxs_data)
                .map(|(_, _, pic)| pic)
                .unwrap_or_default(),
        };
        let group = crate::gxs::create_id::update_identity(&old, &params.name, &avatar)?;
        let ts = group.publish_ts;
        store
            .store_new_group(group)
            .await
            .ok_or("the identity could not be stored")?;
        AVATARS.lock().expect("lock poisoned").insert(id, (ts, Arc::new(avatar)));
        Ok(())
    }
    .await;
    Ok(web::Json(match result {
        Ok(()) => {
            log::info!("updated identity {} ({})", params.name, params.id);
            serde_json::json!({ "retval": true })
        }
        Err(e) => serde_json::json!({ "retval": false, "errorMessage": e }),
    }))
}

pub fn get_entry_points() -> actix_web::Scope {
    web::scope("/rsIdentity")
        .service(rs_identity_get_identities_summaries)
        .service(rs_identity_get_own_signed_ids)
        .service(rs_identity_get_own_pseudonymous_ids)
        .service(rs_identity_get_id_details)
        .service(rs_identity_create_identity)
        .service(rs_identity_get_identity_info)
        .service(rs_identity_set_as_regular_contact)
        .service(rs_identity_is_a_regular_contact)
        .service(rs_identity_get_regular_contacts)
        .service(rs_identity_export_identity_link)
        .service(rs_identity_get_avatar_ids)
        .service(rs_identity_update_identity)
}
