//! Groups restricted to a circle, like libretroshare's `RsGxsNetService`: everything of
//! such a group (its entry in the group list, the group itself, message lists and
//! messages) travels encrypted for the circle's members (`RsNxsEncryptedDataItem`,
//! `GxsSecurity::encrypt()` for several keys), and message sync requests carry a hashed
//! group id (`FLAG_USE_HASHED_GROUP_ID`) so friends outside the circle don't learn it.
//!
//! - who may read: `p3GxsCircles::recipients()`: the identities the circle's owner
//!   invited that asked to join and whose key we have; for the group of a
//!   self-restricted circle itself all invited identities
//! - we decrypt with the private keys of all our identities, like
//!   `RsGxsNetService::decryptSingleNxsItem()`
//!
//! Both lists are kept here by a background task (`spawn_refresher`) so every GXS
//! service can use them without asking the identity and circle services each time.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};

use openssl::{
    rsa::{Padding, Rsa},
    symm::{decrypt, encrypt, Cipher},
};
use retroshare_compat::{
    basics::{GxsGroupId, GxsId},
    gxs::sqlite::types::SubscribeFlags,
};

use crate::model::DataCore;

/// MULTI_ENCRYPTION_FORMAT_v001_HEADER
const FORMAT_ID: u16 = 0xFACE;
/// RSA-2048: every encrypted session key has 256 bytes
const EK_SIZE: usize = 256;
/// EVP_MAX_IV_LENGTH
const IV_SIZE: usize = 16;
/// TLV_TYPE_BIN_ENCRYPTED
const TLV_BIN_ENCRYPTED: u16 = 0x0170;
/// RsNxsSyncMsgReqItem::FLAG_USE_HASHED_GROUP_ID
pub const FLAG_USE_HASHED_GROUP_ID: u8 = 0x02;

/// `GxsSecurity::encrypt()` for several public keys (PKCS#1 DER):
/// `[CE FA][n, 2 bytes LE][n x 256 bytes session key][16 bytes IV][AES-128-CBC data]`
pub fn multi_encrypt(public_keys: &[Vec<u8>], data: &[u8]) -> Result<Vec<u8>, String> {
    if public_keys.is_empty() {
        return Err("no keys to encrypt for".into());
    }
    let mut aes = [0u8; 16];
    let mut iv = [0u8; IV_SIZE];
    openssl::rand::rand_bytes(&mut aes).map_err(|e| e.to_string())?;
    openssl::rand::rand_bytes(&mut iv).map_err(|e| e.to_string())?;
    let mut out = FORMAT_ID.to_le_bytes().to_vec();
    out.extend((public_keys.len() as u16).to_le_bytes());
    for der in public_keys {
        let rsa = Rsa::public_key_from_der_pkcs1(der).map_err(|e| e.to_string())?;
        let mut ek = vec![0u8; rsa.size() as usize];
        let n = rsa.public_encrypt(&aes, &mut ek, Padding::PKCS1).map_err(|e| e.to_string())?;
        if n != EK_SIZE {
            return Err(format!("unexpected key size {n}"));
        }
        out.extend(&ek[..n]);
    }
    out.extend(iv);
    out.extend(encrypt(Cipher::aes_128_cbc(), &aes, Some(&iv), data).map_err(|e| e.to_string())?);
    Ok(out)
}

/// `GxsSecurity::decrypt()` with several private keys (DER): tries every key on every
/// session key. `valid` tells a real result from garbage (a wrong RSA key can give a
/// session key that happens to decrypt without an error).
pub fn multi_decrypt(private_keys: &[Vec<u8>], data: &[u8], valid: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    if data.len() < 4 || u16::from_le_bytes([data[0], data[1]]) != FORMAT_ID {
        return None;
    }
    let n = u16::from_le_bytes([data[2], data[3]]) as usize;
    let iv_at = 4 + n * EK_SIZE;
    let iv = data.get(iv_at..iv_at + IV_SIZE)?;
    let body = data.get(iv_at + IV_SIZE..)?;
    for der in private_keys {
        let Ok(rsa) = Rsa::private_key_from_der(der) else { continue };
        let mut aes = vec![0u8; rsa.size() as usize];
        for i in 0..n {
            let ek = &data[4 + i * EK_SIZE..4 + (i + 1) * EK_SIZE];
            let Ok(len) = rsa.private_decrypt(ek, &mut aes, Padding::PKCS1) else { continue };
            if len != 16 {
                continue;
            }
            if let Ok(plain) = decrypt(Cipher::aes_128_cbc(), &aes[..16], Some(iv), body) {
                if valid(&plain) {
                    return Some(plain);
                }
            }
        }
    }
    None
}

/// `RsGxsNetService::hashGrpId()`: SHA1(peer id || group id), first 16 bytes. The sender
/// hashes with its own id, the receiver with the id of the friend that sent it.
pub fn hash_group_id(group: &GxsGroupId, peer: &[u8; 16]) -> GxsGroupId {
    let mut input = peer.to_vec();
    input.extend(group.0);
    let hash = openssl::sha::sha1(&input);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    GxsGroupId(id)
}

/// The payload of a `RsNxsEncryptedDataItem`: transaction number + TLV with the data.
pub fn encrypted_item_payload(transaction_id: u32, encrypted: &[u8]) -> Vec<u8> {
    let mut out = transaction_id.to_be_bytes().to_vec();
    out.extend(TLV_BIN_ENCRYPTED.to_be_bytes());
    out.extend(((encrypted.len() + 6) as u32).to_be_bytes());
    out.extend(encrypted);
    out
}

/// Opens a `RsNxsEncryptedDataItem` (payload after the transaction number) of service
/// `service`: the inner item as (sub type, payload without the RsItem header).
pub fn open_encrypted_item(service: u16, payload: &[u8]) -> Option<(u8, Vec<u8>)> {
    let head = payload.get(..6)?;
    if u16::from_be_bytes([head[0], head[1]]) != TLV_BIN_ENCRYPTED {
        return None;
    }
    let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
    let encrypted = payload.get(6..len)?;
    let keys = own_keys();
    if keys.is_empty() {
        return None;
    }
    let svc = service.to_be_bytes();
    let plain = multi_decrypt(&keys, encrypted, |d| {
        d.len() >= 8
            && d[0] == 0x02
            && d[1..3] == svc
            && u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize == d.len()
    })?;
    Some((plain[3], plain[8..].to_vec()))
}

/// Encrypts one NXS item (its payload, without RsItem header) of `service` for the
/// readers of `circle` / `group`. `None` when we don't know anyone to encrypt for yet
/// (RetroShare then doesn't send the item either).
pub fn seal_item(service: u16, sub_type: u8, payload: &[u8], circle: &str, group: &str) -> Option<Vec<u8>> {
    let keys = recipients(circle, group)?;
    if keys.is_empty() {
        return None;
    }
    let svc = service.to_be_bytes();
    let mut item = vec![0x02, svc[0], svc[1], sub_type];
    item.extend(((payload.len() + 8) as u32).to_be_bytes());
    item.extend(payload);
    match multi_encrypt(&keys, &item) {
        Ok(enc) => Some(enc),
        Err(err) => {
            log::warn!("can't encrypt for circle {circle}: {err}");
            None
        }
    }
}

// --- who may read, our keys ------------------------------------------------------------

#[derive(Default, Clone)]
struct CircleKeys {
    /// invited identities with a known key
    invited: Vec<Vec<u8>>,
    /// invited identities that asked to join, with a known key
    members: Vec<Vec<u8>>,
}

static OWN_KEYS: RwLock<Vec<Vec<u8>>> = RwLock::new(Vec::new());
static CIRCLES: RwLock<Option<HashMap<String, CircleKeys>>> = RwLock::new(None);

/// private keys (DER) of all our identities
pub fn own_keys() -> Vec<Vec<u8>> {
    OWN_KEYS.read().map(|k| k.clone()).unwrap_or_default()
}

/// public keys to encrypt for when sending something of `group`, restricted to
/// `circle` (`p3GxsCircles::recipients()`); `None` if we don't know the circle (yet)
pub fn recipients(circle: &str, group: &str) -> Option<Vec<Vec<u8>>> {
    let lock = CIRCLES.read().ok()?;
    let keys = lock.as_ref()?.get(circle)?;
    Some(if circle == group { keys.invited.clone() } else { keys.members.clone() })
}

/// is `id` one of the readers of `circle` (for groups other than the circle itself)?
pub fn knows_circle(circle: &str) -> bool {
    CIRCLES.read().ok().and_then(|l| l.as_ref().map(|m| m.contains_key(circle))).unwrap_or(false)
}

/// the invited identities of a circle group (`RsGxsCircleGroupItem::gxsIdSet`, TLV 0x1025)
pub fn invited_of(data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let mut pos = 8; // RsItem header
    while pos + 6 <= data.len() {
        let ty = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u32::from_be_bytes([data[pos + 2], data[pos + 3], data[pos + 4], data[pos + 5]]) as usize;
        if len < 6 || pos + len > data.len() {
            break;
        }
        if ty == 0x1025 {
            out.extend(data[pos + 6..pos + len].chunks_exact(16).map(hex::encode));
        }
        pos += len;
    }
    out
}

/// a membership request (`RsGxsCircleSubscriptionRequestItem`): (time, type 1 join / 2 leave)
pub fn parse_request(data: &[u8]) -> Option<(u32, u8)> {
    if data.get(..4)? != &[0x02, 0x02, 0x18, 0x04][..] {
        return None;
    }
    let ts = u32::from_be_bytes(data.get(8..12)?.try_into().ok()?);
    Some((ts, *data.get(16)?))
}

fn gxs_id(hex_id: &str) -> Option<GxsId> {
    match hex::decode(hex_id) {
        Ok(b) if b.len() == 16 => Some(b.into()),
        _ => None,
    }
}

async fn refresh(core: &DataCore) {
    let ids = core.get_service_data().gxs_id();

    // our identities' private keys
    let mut own = vec![];
    for g in ids.get_group_meta_all().await {
        if g.subscribe_flags.contains(SubscribeFlags::ADMIN) {
            if let Some(key) = ids.get_priv_keys_by_id(&g.group_id.into()).await {
                own.push(key.key_data.as_slice().to_vec());
            }
        }
    }
    if let Ok(mut lock) = OWN_KEYS.write() {
        *lock = own;
    }

    // circles: invited identities and who of them joined
    let circles = core.get_service_data().gxs_circles();
    let mut map = HashMap::new();
    let mut key_cache: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    for meta in circles.get_group_meta_all().await {
        let Some(group) = circles.get_group_with_data(&meta.group_id).await else { continue };
        let invited = invited_of(&group.get_blobs().nxs_data);

        // latest request per identity, signatures checked like the circles page does
        let mut latest: HashMap<String, (u32, u8)> = HashMap::new();
        let mut status = vec![];
        for m in circles.get_messages(&meta.group_id).await {
            let Some((ts, ty)) = parse_request(&m.data) else { continue };
            if m.status & 1 == 0 {
                let Some(author) = gxs_id(&m.author_id) else { continue };
                let Some(key) = ids.get_pub_keys_by_id(&author).await else { continue };
                match crate::gxs::create_id::verify_msg_author_signature(&m.meta, &m.data, &key) {
                    Ok(true) => status.push((m.msg_id.to_owned(), 1)),
                    _ => {
                        status.push((m.msg_id.to_owned(), -1));
                        continue;
                    }
                }
            }
            let e = latest.entry(m.author_id.to_owned()).or_insert((0, 0));
            if ts >= e.0 {
                *e = (ts, ty);
            }
        }
        if !status.is_empty() {
            circles.set_message_status(status).await;
        }

        let mut keys = CircleKeys::default();
        for id in invited {
            if !key_cache.contains_key(&id) {
                let key = match gxs_id(&id) {
                    // asking for an unknown identity also fetches it from friends
                    Some(gid) => ids.get_pub_keys_by_id(&gid).await.map(|k| k.key_data.as_slice().to_vec()),
                    None => None,
                };
                key_cache.insert(id.to_owned(), key);
            }
            let Some(Some(key)) = key_cache.get(&id) else { continue };
            keys.invited.push(key.to_owned());
            if latest.get(&id).map(|(_, ty)| *ty == 1).unwrap_or(false) {
                keys.members.push(key.to_owned());
            }
        }
        map.insert(meta.group_id.to_string(), keys);
    }
    if let Ok(mut lock) = CIRCLES.write() {
        *lock = Some(map);
    }
}

/// Keeps our keys and the circles' readers up to date (every 30 seconds).
pub fn spawn_refresher(core: Arc<DataCore>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            refresh(&core).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_roundtrip() {
        let a = Rsa::generate(2048).unwrap();
        let b = Rsa::generate(2048).unwrap();
        let c = Rsa::generate(2048).unwrap();
        let pubs = vec![a.public_key_to_der_pkcs1().unwrap(), b.public_key_to_der_pkcs1().unwrap()];
        let data = b"some item of a restricted forum".to_vec();
        let enc = multi_encrypt(&pubs, &data).unwrap();
        assert_eq!(&enc[..4], &[0xce, 0xfa, 2, 0]);
        let ok = |d: &[u8]| d.starts_with(b"some");
        assert_eq!(multi_decrypt(&[b.private_key_to_der().unwrap()], &enc, ok).unwrap(), data);
        assert!(multi_decrypt(&[c.private_key_to_der().unwrap()], &enc, ok).is_none());
    }

    #[test]
    fn hashed_group_id() {
        let g = GxsGroupId([1; 16]);
        let h = hash_group_id(&g, &[2; 16]);
        let mut input = vec![2u8; 16];
        input.extend([1u8; 16]);
        assert_eq!(&h.0[..], &openssl::sha::sha1(&input)[..16]);
    }
}
