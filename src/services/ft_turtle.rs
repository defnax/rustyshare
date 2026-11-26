//! Anonymous file transfer and search through turtle tunnels, like libretroshare's
//! `ftServer` as a turtle client (`ft/ftserver.cc`, `turtle/p3turtle.cc`):
//!
//! - tunnels for a file are dug for H(H(F)), the SHA1 of the file hash, so nodes on the
//!   way don't learn which file it is (ftServer::encryptHash()); the end that has the
//!   file answers when the file is in a folder shared for anonymous download (or is an
//!   attached file)
//! - file items (RsTurtleFileRequestItem, ...DataItem, ...MapRequestItem, ...MapItem,
//!   ...ChunkCrcRequestItem, ...ChunkCrcItem) travel encrypted in turtle generic data:
//!   `ae ad 02 01 | nonce (12) | size (u32 LE) | ChaCha20(item) | HMAC-SHA256 tag (16)`,
//!   key SHA256(F) (librs::crypto::encryptAuthenticateData() + AEAD_chacha20_sha256)
//! - searches: string (one word) and "regexp" (LinearizedExpression) requests go from
//!   friend to friend; nodes answer with the files of folders shared for anonymous search
//!
//! The turtle service runs the tunnels and the searches; the file transfer service sends
//! and gets the file items. They talk through two channels.

use std::sync::OnceLock;

use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    sign::Signer,
    symm::{decrypt, encrypt, Cipher},
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::{
    files::{self, Hash},
    services::gxs_tunnel::Vpid,
};

// turtle item sub types of the file items
pub const SUB_FILE_REQUEST: u8 = 0x07;
pub const SUB_FILE_DATA: u8 = 0x08;
pub const SUB_FILE_MAP: u8 = 0x10;
pub const SUB_FILE_MAP_REQUEST: u8 = 0x11;
pub const SUB_CHUNK_CRC: u8 = 0x14;
pub const SUB_CHUNK_CRC_REQUEST: u8 = 0x15;

// search items
pub const SUB_STRING_SEARCH_REQUEST: u8 = 0x01;
pub const SUB_FT_SEARCH_RESULT: u8 = 0x02;
pub const SUB_REGEXP_SEARCH_REQUEST: u8 = 0x09;

/// RsServiceType::TURTLE
const TURTLE_SERVICE: u16 = 0x0014;
const TLV_TYPE_STR_NAME: u16 = 0x0051;
const TLV_TYPE_STR_VALUE: u16 = 0x0054;

/// p3turtle performLocalSearch_files(): RSTURTLE_MAX_SEARCH_RESPONSE_SIZE
const MAX_SEARCH_RESPONSE_SIZE: usize = 10000;
/// TURTLE_SEARCH_RESULT_MAX_HITS_FILES
pub const MAX_HITS_FILES: u32 = 5000;

/// file transfer -> turtle
#[derive(Debug)]
pub enum FtCmd {
    /// dig tunnels for this H(H(F)) (a download)
    Monitor(Hash),
    StopMonitor(Hash),
    /// an encrypted file item into a tunnel
    Send { vpid: Vpid, data: Vec<u8> },
    /// a search of ours: request id and the item (sub type, payload)
    Search { request_id: u32, sub_type: u8, payload: Vec<u8> },
}

/// turtle -> file transfer
#[derive(Debug)]
pub enum FtEvent {
    /// a tunnel for H(H(F)) is there (client_side: we dug it, the other end has the file)
    Source { enc_hash: Hash, vpid: Vpid, client_side: bool },
    SourceGone { vpid: Vpid },
    /// encrypted file item from a tunnel
    Data { vpid: Vpid, enc_hash: Hash, client_side: bool, data: Vec<u8> },
}

static CMD: OnceLock<UnboundedSender<FtCmd>> = OnceLock::new();
static EVT: OnceLock<UnboundedSender<FtEvent>> = OnceLock::new();

/// for the turtle service: the commands of the file transfer
pub fn commands() -> UnboundedReceiver<FtCmd> {
    let (tx, rx) = unbounded_channel();
    let _ = CMD.set(tx);
    rx
}

/// for the file transfer service: what happens in the tunnels
pub fn events() -> UnboundedReceiver<FtEvent> {
    let (tx, rx) = unbounded_channel();
    let _ = EVT.set(tx);
    rx
}

pub fn command(cmd: FtCmd) -> bool {
    CMD.get().map(|tx| tx.send(cmd).is_ok()).unwrap_or(false)
}

pub fn event(evt: FtEvent) {
    if let Some(tx) = EVT.get() {
        let _ = tx.send(evt);
    }
}

/// ftServer::encryptHash(): H(H(F))
pub fn encrypt_hash(hash: &Hash) -> Hash {
    openssl::sha::sha1(hash)
}

/// ftServer::handleTunnelRequest(): do we have the file whose hash hashes to this?
pub fn is_ours(enc_hash: &Hash) -> bool {
    files::files().map(|f| f.anon_file(enc_hash).is_some()).unwrap_or(false)
}

// --- encryption (librs::crypto::encryptAuthenticateData) ---------------------------------

/// ftServer::deriveEncryptionKey(): SHA256 of the file hash
fn key_of(hash: &Hash) -> [u8; 32] {
    openssl::sha::sha256(hash)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
    let pkey = PKey::hmac(key).ok()?;
    let mut s = Signer::new(MessageDigest::sha256(), &pkey).ok()?;
    for p in parts {
        s.update(p).ok()?;
    }
    s.sign_to_vec().ok()
}

/// chacha20_encrypt_openssl(): the IV is the block counter (1, little endian) and the nonce
fn chacha20(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut iv = 1u32.to_le_bytes().to_vec();
    iv.extend(nonce);
    encrypt(Cipher::chacha20(), key, Some(&iv), data).ok()
}

/// An item for a tunnel, encrypted with the file hash (format 02: ChaCha20 + HMAC-SHA256).
pub fn encrypt_item(real_hash: &Hash, clear: &[u8]) -> Option<Vec<u8>> {
    let key = key_of(real_hash);
    let mut nonce = [0u8; 12];
    openssl::rand::rand_bytes(&mut nonce).ok()?;
    let size = (clear.len() as u32).to_le_bytes();
    let cipher = chacha20(&key, &nonce, clear)?;
    let tag = hmac_sha256(&key, &[&nonce, &size, &cipher])?;
    let mut out = Vec::with_capacity(4 + 12 + 4 + cipher.len() + 16);
    out.extend([0xae, 0xad, 0x02, 0x01]);
    out.extend(nonce);
    out.extend(size);
    out.extend(cipher);
    out.extend(&tag[..16]);
    Some(out)
}

/// librs::crypto::decryptAuthenticateData(): formats 01 (Poly1305) and 02 (HMAC-SHA256)
pub fn decrypt_item(real_hash: &Hash, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 + 12 + 4 + 16 || data[0] != 0xae || data[1] != 0xad || data[3] != 0x01 {
        return None;
    }
    let nonce = &data[4..16];
    let size_bytes = &data[16..20];
    let size = u32::from_le_bytes(size_bytes.try_into().ok()?) as usize;
    if 4 + 12 + 4 + size + 16 != data.len() {
        return None;
    }
    let cipher = &data[20..20 + size];
    let tag = &data[20 + size..];
    let key = key_of(real_hash);
    match data[2] {
        0x02 => {
            let computed = hmac_sha256(&key, &[nonce, size_bytes, cipher])?;
            if !openssl::memcmp::eq(&computed[..16], tag) {
                return None;
            }
            chacha20(&key, nonce, cipher)
        }
        0x01 => {
            // RFC 7539 AEAD, the additional data is the nonce and the size
            let mut aad = nonce.to_vec();
            aad.extend(size_bytes);
            openssl::symm::decrypt_aead(Cipher::chacha20_poly1305(), &key, Some(nonce), &aad, cipher, tag).ok()
        }
        _ => None,
    }
}

// --- file items ----------------------------------------------------------------------

/// an RsTurtleItem: version 2, service turtle, sub type, size
pub fn turtle_item(sub_type: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x02];
    v.extend(TURTLE_SERVICE.to_be_bytes());
    v.push(sub_type);
    v.extend(((body.len() + 8) as u32).to_be_bytes());
    v.extend(body);
    v
}

/// (sub type, body) of a decrypted RsTurtleItem
pub fn parse_turtle_item(d: &[u8]) -> Option<(u8, &[u8])> {
    if d.len() < 8 || d[0] != 0x02 || u16::from_be_bytes([d[1], d[2]]) != TURTLE_SERVICE {
        return None;
    }
    let size = u32::from_be_bytes(d[4..8].try_into().ok()?) as usize;
    Some((d[3], d.get(8..size)?))
}

/// RsTurtleFileRequestItem: tunnel id, offset u64, size u32
pub fn file_request(offset: u64, size: u32) -> Vec<u8> {
    let mut b = 0u32.to_be_bytes().to_vec();
    b.extend(offset.to_be_bytes());
    b.extend(size.to_be_bytes());
    turtle_item(SUB_FILE_REQUEST, &b)
}

/// RsTurtleFileDataItem: tunnel id, offset u64, u32 size + data
pub fn file_data(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut b = 0u32.to_be_bytes().to_vec();
    b.extend(offset.to_be_bytes());
    b.extend((data.len() as u32).to_be_bytes());
    b.extend(data);
    turtle_item(SUB_FILE_DATA, &b)
}

/// RsTurtleFileMapRequestItem: tunnel id, direction
pub fn file_map_request() -> Vec<u8> {
    turtle_item(SUB_FILE_MAP_REQUEST, &[0u8; 8])
}

/// RsTurtleFileMapItem: tunnel id, direction, compressed map (u32 count + u32s)
pub fn file_map(map: &[u32]) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b.extend((map.len() as u32).to_be_bytes());
    for w in map {
        b.extend(w.to_be_bytes());
    }
    turtle_item(SUB_FILE_MAP, &b)
}

/// RsTurtleChunkCrcItem: tunnel id, chunk number, SHA1
pub fn chunk_crc(chunk: u32, sha1: &Hash) -> Vec<u8> {
    let mut b = 0u32.to_be_bytes().to_vec();
    b.extend(chunk.to_be_bytes());
    b.extend(sha1);
    turtle_item(SUB_CHUNK_CRC, &b)
}

pub fn be_u32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

pub fn be_u64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

// --- search --------------------------------------------------------------------------

fn tlv_string(ty: u16, s: &str) -> Vec<u8> {
    let mut v = ty.to_be_bytes().to_vec();
    v.extend(((s.len() + 6) as u32).to_be_bytes());
    v.extend(s.as_bytes());
    v
}

/// (string, length of the TLV) of a string TLV
fn read_tlv_string(d: &[u8]) -> Option<(String, usize)> {
    let len = be_u32(d, 2)? as usize;
    if len < 6 {
        return None;
    }
    Some((String::from_utf8_lossy(d.get(6..len)?).into_owned(), len))
}

/// Our search, like SearchDialog: one word as RsTurtleStringSearchRequestItem, several as
/// RsTurtleRegExpSearchRequestItem with NameExpression(ContainsAllStrings, words, ignore case).
/// Returns (sub type, payload).
pub fn search_request(request_id: u32, words: &[String]) -> (u8, Vec<u8>) {
    if words.len() == 1 {
        let mut p = tlv_string(TLV_TYPE_STR_VALUE, &words[0]);
        p.extend(request_id.to_be_bytes());
        p.extend(0u16.to_be_bytes());
        return (SUB_STRING_SEARCH_REQUEST, p);
    }
    let mut p = request_id.to_be_bytes().to_vec();
    p.extend(0u16.to_be_bytes());
    // LinearizedExpression: tokens, ints, strings
    p.extend(1u32.to_be_bytes());
    p.push(EXPR_NAME);
    let ints = [1u32 /* ContainsAllStrings */, 1 /* ignore case */, words.len() as u32];
    p.extend((ints.len() as u32).to_be_bytes());
    for i in ints {
        p.extend(i.to_be_bytes());
    }
    p.extend((words.len() as u32).to_be_bytes());
    for w in words {
        p.extend(tlv_string(TLV_TYPE_STR_VALUE, w));
    }
    (SUB_REGEXP_SEARCH_REQUEST, p)
}

/// (request id, depth, offset of the depth) of a search request
pub fn search_request_header(sub_type: u8, p: &[u8]) -> Option<(u32, u16, usize)> {
    let at = match sub_type {
        SUB_STRING_SEARCH_REQUEST => read_tlv_string(p)?.1,
        _ => 0,
    };
    Some((be_u32(p, at)?, u16::from_be_bytes(p.get(at + 4..at + 6)?.try_into().ok()?), at + 4))
}

// LinearizedExpression tokens
const EXPR_DATE: u8 = 0;
const EXPR_POP: u8 = 1;
const EXPR_SIZE: u8 = 2;
const EXPR_HASH: u8 = 3;
const EXPR_NAME: u8 = 4;
const EXPR_PATH: u8 = 5;
const EXPR_EXT: u8 = 6;
const EXPR_COMP: u8 = 7;
const EXPR_SIZE_MB: u8 = 8;

#[derive(Debug)]
enum Expr {
    Str { token: u8, op: u32, terms: Vec<String> },
    Rel { token: u8, op: u32, low: i64, high: i64 },
    Comp { op: u32, a: Box<Expr>, b: Box<Expr> },
}

struct LinExpr {
    tokens: Vec<u8>,
    ints: Vec<u32>,
    strings: Vec<String>,
}

fn parse_lin_expr(p: &[u8]) -> Option<LinExpr> {
    let mut at = 0;
    let n = be_u32(p, at)? as usize;
    at += 4;
    let tokens = p.get(at..at + n)?.to_vec();
    at += n;
    let n = be_u32(p, at)? as usize;
    at += 4;
    let mut ints = vec![];
    for _ in 0..n.min(1000) {
        ints.push(be_u32(p, at)?);
        at += 4;
    }
    let n = be_u32(p, at)? as usize;
    at += 4;
    let mut strings = vec![];
    for _ in 0..n.min(100) {
        let (s, len) = read_tlv_string(p.get(at..)?)?;
        strings.push(s);
        at += len;
    }
    Some(LinExpr { tokens, ints, strings })
}

/// LinearizedExpression::toExpr()
fn to_expr(e: &LinExpr, t: &mut usize, i: &mut usize, s: &mut usize, depth: u32) -> Option<Expr> {
    if depth > 32 {
        return None;
    }
    let tok = *e.tokens.get(*t)?;
    *t += 1;
    let mut int = || -> Option<u32> {
        let v = *e.ints.get(*i)?;
        *i += 1;
        Some(v)
    };
    match tok {
        EXPR_DATE | EXPR_POP | EXPR_SIZE | EXPR_SIZE_MB => {
            let op = int()?;
            let low = int()? as i32 as i64;
            let high = int()? as i32 as i64;
            Some(Expr::Rel { token: tok, op, low, high })
        }
        EXPR_HASH | EXPR_NAME | EXPR_PATH | EXPR_EXT => {
            let op = int()?;
            let _ignore_case = int()?;
            let n = int()? as usize;
            let mut terms = vec![];
            for _ in 0..n {
                terms.push(e.strings.get(*s)?.clone());
                *s += 1;
            }
            Some(Expr::Str { token: tok, op, terms })
        }
        EXPR_COMP => {
            let op = int()?;
            let a = to_expr(e, t, i, s, depth + 1)?;
            let b = to_expr(e, t, i, s, depth + 1)?;
            Some(Expr::Comp { op, a: Box::new(a), b: Box::new(b) })
        }
        _ => None,
    }
}

struct FileEntry<'a> {
    name: &'a str,
    path: &'a str,
    hash: String,
    size: u64,
    mtime: u32,
}

/// StringExpression::evalStr(): contains (ignoring case) any / all, or equals
fn eval_str(op: u32, terms: &[String], s: &str) -> bool {
    let low = s.to_lowercase();
    match op {
        0 => terms.iter().any(|t| low.contains(&t.to_lowercase())),
        1 => terms.iter().all(|t| low.contains(&t.to_lowercase())),
        2 => terms.iter().any(|t| t == s),
        _ => false,
    }
}

/// RelExpression::evalRel() (the stored value is on the left, like RetroShare)
fn eval_rel(op: u32, low: i64, high: i64, v: i64) -> bool {
    match op {
        0 => low == v,
        1 => low >= v,
        2 => low > v,
        3 => low <= v,
        4 => low < v,
        5 => low <= v && v <= high,
        _ => false,
    }
}

fn eval(e: &Expr, f: &FileEntry) -> bool {
    match e {
        Expr::Str { token, op, terms } => match *token {
            EXPR_NAME => eval_str(*op, terms, f.name),
            EXPR_HASH => eval_str(*op, terms, &f.hash),
            // RetroShare turns EXPR_PATH into an extension expression as well
            EXPR_EXT | EXPR_PATH => match f.name.rfind('.') {
                Some(i) if i + 1 < f.name.len() => eval_str(*op, terms, &f.name[i + 1..]),
                _ => false,
            },
            _ => eval_str(*op, terms, f.path),
        },
        Expr::Rel { token, op, low, high } => {
            let v = match *token {
                EXPR_DATE => f.mtime as i64,
                EXPR_POP => 0,
                EXPR_SIZE => f.size.min(i32::MAX as u64) as i64,
                _ => (f.size >> 20) as i64,
            };
            eval_rel(*op, *low, *high, v)
        }
        Expr::Comp { op, a, b } => {
            let (x, y) = (eval(a, f), eval(b, f));
            match op {
                0 => x && y,
                1 => x || y,
                2 => x ^ y,
                _ => false,
            }
        }
    }
}

pub struct Hit {
    pub name: String,
    pub size: u64,
    pub hash: Hash,
}

/// p3turtle::performLocalSearch_files(): our files in folders shared for anonymous search
pub fn local_search(sub_type: u8, p: &[u8]) -> Vec<Hit> {
    enum Q {
        Words(String),
        Expr(Expr),
    }
    let q = match sub_type {
        SUB_STRING_SEARCH_REQUEST => match read_tlv_string(p) {
            Some((s, _)) if !s.trim().is_empty() => Q::Words(s.to_lowercase()),
            _ => return vec![],
        },
        SUB_REGEXP_SEARCH_REQUEST => {
            let Some(lin) = p.get(6..).and_then(parse_lin_expr) else { return vec![] };
            let (mut t, mut i, mut s) = (0, 0, 0);
            match to_expr(&lin, &mut t, &mut i, &mut s, 0) {
                Some(e) => Q::Expr(e),
                None => return vec![],
            }
        }
        _ => return vec![],
    };
    let Some(f) = files::files() else { return vec![] };
    let mut hits = vec![];
    for d in f.local.dirs.iter().filter(|d| d.flags & files::DIR_FLAGS_ANONYMOUS_SEARCH != 0) {
        let path = d.path.display().to_string();
        for fl in &d.files {
            let ok = match &q {
                Q::Words(w) => fl.name.to_lowercase().contains(w.as_str()),
                Q::Expr(e) => eval(
                    e,
                    &FileEntry { name: &fl.name, path: &path, hash: files::hash_hex(&fl.hash), size: fl.size, mtime: fl.mtime },
                ),
            };
            if ok {
                hits.push(Hit { name: fl.name.clone(), size: fl.size, hash: fl.hash });
                if hits.len() as u32 >= MAX_HITS_FILES {
                    return hits;
                }
            }
        }
    }
    hits
}

/// RsTurtleFTSearchResultItems for the hits, each about 10000 bytes at most
pub fn result_items(request_id: u32, hits: &[Hit]) -> Vec<Vec<u8>> {
    let mut items = vec![];
    let mut cur: Vec<&Hit> = vec![];
    let mut size = 0;
    let flush = |cur: &mut Vec<&Hit>, items: &mut Vec<Vec<u8>>| {
        if cur.is_empty() {
            return;
        }
        let mut p = request_id.to_be_bytes().to_vec();
        p.extend(0u16.to_be_bytes());
        p.extend((cur.len() as u32).to_be_bytes());
        for h in cur.iter() {
            p.extend(h.size.to_be_bytes());
            p.extend(h.hash);
            p.extend(tlv_string(TLV_TYPE_STR_NAME, &h.name));
        }
        items.push(p);
        cur.clear();
    };
    for h in hits {
        cur.push(h);
        size += 8 + 20 + h.name.len();
        if size > MAX_SEARCH_RESPONSE_SIZE {
            flush(&mut cur, &mut items);
            size = 0;
        }
    }
    flush(&mut cur, &mut items);
    items
}

/// (request id, hits) of a RsTurtleFTSearchResultItem
pub fn parse_results(p: &[u8]) -> Option<(u32, Vec<Hit>)> {
    let request_id = be_u32(p, 0)?;
    let n = be_u32(p, 6)? as usize;
    let mut at = 10;
    let mut hits = vec![];
    for _ in 0..n.min(10000) {
        let size = be_u64(p, at)?;
        let hash: Hash = p.get(at + 8..at + 28)?.try_into().ok()?;
        let (name, len) = read_tlv_string(p.get(at + 28..)?)?;
        at += 28 + len;
        hits.push(Hit { name, size, hash });
    }
    Some((request_id, hits))
}

/// how many results a result item carries (for the forwarding limit)
pub fn result_count(sub_type: u8, p: &[u8]) -> u32 {
    if sub_type == SUB_FT_SEARCH_RESULT {
        be_u32(p, 6).unwrap_or(0)
    } else {
        // RsTurtleGenericSearchResultItem::count(): a guess from the size
        (p.len() as u32) / 50
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_round_trip() {
        let h = [7u8; 20];
        let clear = file_request(1 << 20, 65536);
        let enc = encrypt_item(&h, &clear).unwrap();
        assert_eq!(&enc[..4], &[0xae, 0xad, 0x02, 0x01]);
        assert_eq!(decrypt_item(&h, &enc).unwrap(), clear);
        assert!(decrypt_item(&[8u8; 20], &enc).is_none());
        let (sub, body) = parse_turtle_item(&clear).unwrap();
        assert_eq!(sub, SUB_FILE_REQUEST);
        assert_eq!(be_u64(body, 4), Some(1 << 20));
    }

    #[test]
    fn regexp_request() {
        let (sub, p) = search_request(42, &["foo".into(), "bar".into()]);
        assert_eq!(sub, SUB_REGEXP_SEARCH_REQUEST);
        assert_eq!(search_request_header(sub, &p), Some((42, 0, 4)));
        let lin = parse_lin_expr(&p[6..]).unwrap();
        let (mut t, mut i, mut s) = (0, 0, 0);
        let e = to_expr(&lin, &mut t, &mut i, &mut s, 0).unwrap();
        let f = FileEntry { name: "My FOO and Bar.mp3", path: "", hash: String::new(), size: 1, mtime: 0 };
        assert!(eval(&e, &f));
        let g = FileEntry { name: "foo.mp3", ..f };
        assert!(!eval(&e, &g));
        let (sub, p) = search_request(7, &["word".into()]);
        assert_eq!(sub, SUB_STRING_SEARCH_REQUEST);
        assert_eq!(search_request_header(sub, &p), Some((7, 0, 14)));
    }

    #[test]
    fn results_round_trip() {
        let hits = vec![Hit { name: "a.txt".into(), size: 5, hash: [1; 20] }, Hit { name: "b".into(), size: 9, hash: [2; 20] }];
        let items = result_items(9, &hits);
        assert_eq!(items.len(), 1);
        let (id, back) = parse_results(&items[0]).unwrap();
        assert_eq!(id, 9);
        assert_eq!(back.len(), 2);
        assert_eq!(back[1].name, "b");
        assert_eq!(result_count(SUB_FT_SEARCH_RESULT, &items[0]), 2);
    }
}
