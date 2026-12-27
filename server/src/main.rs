mod s3;

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const SCHEMA_SQL: &str = include_str!("../../schema.sql");
const DEFAULT_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_SNAPSHOT_CHARS: usize = 4_000_000;
const LOW_RAM_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const LOW_RAM_MAX_SNAPSHOT_CHARS: usize = 1_500_000;
const MAX_DELTA_CHARS: usize = 512_000;
const MAX_DELTAS_PER_BATCH: usize = 200;
const AUTH_FAIL_WINDOW_MS: i64 = 60_000;
const AUTH_FAIL_LIMIT: u32 = 10;

#[derive(Clone, Copy)]
pub struct DbTuning {
    pub low_ram: bool,
    pub cache_kib: i64,
    pub journal_mode: &'static str,
}

impl Default for DbTuning {
    fn default() -> Self {
        Self { low_ram: false, cache_kib: 2048, journal_mode: "WAL" }
    }
}

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Connection>>,
    access_key: Option<String>,
    allow_new_vaults: bool,
    max_vaults: usize,
    allowed_vaults: Option<HashSet<String>>,
    auth_failures: Arc<Mutex<HashMap<String, (u32, i64)>>>,
    low_ram: bool,
    max_body_bytes: usize,
    max_snapshot_chars: usize,
    cache_s3: Option<Arc<s3::S3CacheConfig>>,
}

impl AppState {
    pub fn new(conn: Connection, access_key: Option<String>) -> Self {
        Self {
            db: Arc::new(Mutex::new(conn)),
            access_key,
            allow_new_vaults: true,
            max_vaults: 0,
            allowed_vaults: None,
            auth_failures: Arc::new(Mutex::new(HashMap::new())),
            low_ram: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_snapshot_chars: DEFAULT_MAX_SNAPSHOT_CHARS,
            cache_s3: None,
        }
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SnapshotPayload {
    pub seq: i64,
    pub created_ms: i64,
    pub cipher_b64: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DeltaOut {
    pub seq: i64,
    pub device_id: String,
    pub created_ms: i64,
    pub cipher_b64: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SyncGetResponse {
    pub head_seq: i64,
    pub snapshot: Option<SnapshotPayload>,
    pub deltas: Vec<DeltaOut>,
}

#[derive(Deserialize)]
struct DeltaIn {
    client_id: String,
    #[serde(default)]
    created_ms: i64,
    cipher_b64: String,
}

#[derive(Deserialize)]
struct SnapshotIn {
    #[serde(default)]
    created_ms: i64,
    cipher_b64: String,
}

#[derive(Deserialize)]
struct SyncPostRequest {
    device_id: String,
    #[serde(default)]
    since: i64,
    #[serde(default)]
    deltas: Vec<DeltaIn>,
    snapshot: Option<SnapshotIn>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SyncPostResponse {
    pub head_seq: i64,
    pub acked: usize,
    pub snapshot: Option<SnapshotPayload>,
    pub deltas: Vec<DeltaOut>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn timing_safe_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn valid_vault_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_cache_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

enum CacheRoute<'a> {
    Get(&'a str),
    Upload(&'a str),
    Invalid,
}

fn parse_cache_route(path: &str) -> Option<CacheRoute<'_>> {
    let rest = path.strip_prefix("/v1/cache/")?;
    if let Some(key) = rest.strip_suffix("/upload") {
        return Some(if valid_cache_key(key) { CacheRoute::Upload(key) } else { CacheRoute::Invalid });
    }
    Some(if valid_cache_key(rest) { CacheRoute::Get(rest) } else { CacheRoute::Invalid })
}

pub struct ApiResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

fn hdr<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn api_json<T: Serialize>(status: u16, val: &T) -> ApiResponse {
    ApiResponse {
        status,
        body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        headers: Vec::new(),
    }
}

fn api_redirect(location: String) -> ApiResponse {
    ApiResponse {
        status: 307,
        body: Vec::new(),
        headers: vec![("Location".to_string(), location)],
    }
}

fn api_err(status: u16, msg: &str) -> ApiResponse {
    api_json(status, &ErrorBody { error: msg })
}

fn tiny_headers(req: &Request) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .map(|h| (h.field.as_str().as_str().to_string(), h.value.as_str().to_string()))
        .collect()
}

fn into_tiny_response(r: ApiResponse) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_data(r.body)
        .with_status_code(StatusCode(r.status))
        .with_header(Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
    for (k, v) in r.headers {
        if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            resp.add_header(h);
        }
    }
    resp
}

pub fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    open_db_with_tuning(path, DbTuning::default())
}

pub fn open_db_with_tuning(path: &Path, tuning: DbTuning) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(path)?;
    configure_conn(&conn, tuning)?;
    Ok(conn)
}

pub fn open_db_in_memory() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    configure_conn(&conn, DbTuning::default())?;
    Ok(conn)
}

fn configure_conn(conn: &Connection, tuning: DbTuning) -> rusqlite::Result<()> {
    let cache = tuning.cache_kib.max(64);
    let mode = tuning.journal_mode;
    let extra = if tuning.low_ram {
        "PRAGMA mmap_size = 0; PRAGMA temp_store = FILE;"
    } else {
        ""
    };
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = {mode};
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -{cache};
         {extra}"
    ))?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(())
}

fn load_snapshot_and_deltas(
    conn: &Connection,
    vault_id: &str,
    since: i64,
    device_filter: Option<&str>,
) -> rusqlite::Result<(Option<SnapshotPayload>, Vec<DeltaOut>)> {
    let snap: Option<(i64, i64, String)> = conn
        .query_row(
            "SELECT seq, created_ms, cipher_b64 FROM snapshots WHERE vault_id = ?1",
            params![vault_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let mut delta_after = since;
    let mut send_snap = None;
    if let Some((seq, created_ms, cipher_b64)) = snap {
        if since == 0 || seq > since {
            delta_after = delta_after.max(seq);
            send_snap = Some(SnapshotPayload { seq, created_ms, cipher_b64 });
        }
    }

    let mut out = Vec::new();
    if let Some(dev) = device_filter {
        let mut stmt = conn.prepare(
            "SELECT seq, device_id, created_ms, cipher_b64 FROM deltas WHERE vault_id = ?1 AND seq > ?2 AND device_id != ?3 ORDER BY seq ASC LIMIT 1000",
        )?;
        let rows = stmt.query_map(params![vault_id, delta_after, dev], |r| {
            Ok(DeltaOut { seq: r.get(0)?, device_id: r.get(1)?, created_ms: r.get(2)?, cipher_b64: r.get(3)? })
        })?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, device_id, created_ms, cipher_b64 FROM deltas WHERE vault_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT 1000",
        )?;
        let rows = stmt.query_map(params![vault_id, delta_after], |r| {
            Ok(DeltaOut { seq: r.get(0)?, device_id: r.get(1)?, created_ms: r.get(2)?, cipher_b64: r.get(3)? })
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok((send_snap, out))
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

fn client_ip_from(headers: &[(String, String)], remote_ip: Option<&str>) -> String {
    hdr(headers, "cf-connecting-ip")
        .map(str::to_string)
        .or_else(|| {
            hdr(headers, "x-forwarded-for")
                .and_then(|s| s.split(',').next().map(str::trim).map(str::to_string))
        })
        .or_else(|| remote_ip.map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
}

fn is_rate_limited(state: &AppState, ip: &str, now: i64) -> bool {
    let mut map = state.auth_failures.lock().unwrap();
    if let Some(&(count, window_start)) = map.get(ip) {
        if now - window_start > AUTH_FAIL_WINDOW_MS {
            map.remove(ip);
            return false;
        }
        return count >= AUTH_FAIL_LIMIT;
    }
    false
}

fn record_auth_failure(state: &AppState, ip: &str, now: i64) {
    let mut map = state.auth_failures.lock().unwrap();
    let cap = if state.low_ram { 256 } else { 4096 };
    if map.len() > cap {
        map.retain(|_, (_, start)| now - *start <= AUTH_FAIL_WINDOW_MS);
    }
    let entry = map.entry(ip.to_string()).or_insert((0, now));
    if now - entry.1 > AUTH_FAIL_WINDOW_MS {
        *entry = (1, now);
    } else {
        entry.0 = entry.0.saturating_add(1);
    }
}

fn clear_auth_failures(state: &AppState, ip: &str) {
    state.auth_failures.lock().unwrap().remove(ip);
}

fn authorize_headers(
    headers: &[(String, String)],
    state: &AppState,
    ip: &str,
    now: i64,
) -> Result<(String, String), ApiResponse> {
    if is_rate_limited(state, ip, now) {
        return Err(api_err(429, "Too many failed auth attempts; try again later"));
    }
    if let Some(required) = state.access_key.as_deref().filter(|k| !k.is_empty()) {
        let provided = hdr(headers, "x-holo-access").unwrap_or_default();
        if !timing_safe_eq(provided, required) {
            record_auth_failure(state, ip, now);
            return Err(api_err(403, "Invalid server access key"));
        }
    }
    let vault_id = hdr(headers, "x-holo-vault")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !valid_vault_id(&vault_id) {
        return Err(api_err(400, "Missing or invalid X-Holo-Vault header"));
    }
    let auth = hdr(headers, "authorization").unwrap_or_default();
    let token = auth.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
    if token.len() < 16 {
        record_auth_failure(state, ip, now);
        return Err(api_err(401, "Missing Bearer token"));
    }
    Ok((vault_id, sha256_hex(token)))
}

enum Preflight {
    Done(ApiResponse),
    NeedPostBody {
        vault_id: String,
        auth_hash: String,
        ip: String,
    },
}

fn preflight_request(
    method: &str,
    raw_url: &str,
    headers: &[(String, String)],
    body_len_hint: Option<usize>,
    remote_ip: Option<&str>,
    state: &AppState,
) -> Preflight {
    let path = raw_url.split('?').next().unwrap_or("/").trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    if method == "GET" && (path == "/v1/health" || path == "/") {
        return Preflight::Done(api_json(
            200,
            &serde_json::json!({
                "ok": true,
                "server": "holo-sync",
                "backend": "sqlite-rust",
                "version": 1,
                "cloud_cache": state.cache_s3.is_some(),
            }),
        ));
    }

    if let Some(route) = parse_cache_route(path) {
        let now = now_ms();
        let ip = client_ip_from(headers, remote_ip);
        let (vault_id, auth_hash) = match authorize_headers(headers, state, &ip, now) {
            Ok(ok) => ok,
            Err(resp) => return Preflight::Done(resp),
        };
        let vault_ok = {
            let conn = state.db.lock().unwrap();
            let stored: Option<String> = conn
                .query_row(
                    "SELECT auth_hash FROM vaults WHERE vault_id = ?1",
                    params![vault_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            stored.is_some_and(|h| timing_safe_eq(&h, &auth_hash))
        };
        if !vault_ok {
            record_auth_failure(state, &ip, now);
            return Preflight::Done(api_err(401, "Wrong sync passphrase for this vault"));
        }
        clear_auth_failures(state, &ip);

        let Some(s3) = state.cache_s3.as_deref() else {
            return Preflight::Done(api_err(501, "Cloud cache is not configured on this server"));
        };
        let now_secs = (now / 1000).max(0) as u64;
        return Preflight::Done(match (route, method) {
            (CacheRoute::Invalid, _) => api_err(400, "Invalid cache key"),
            (CacheRoute::Get(key), "GET") => {
                let obj_key = format!("v1/{vault_id}/{key}.bin");
                api_redirect(s3.presign("GET", &obj_key, now_secs))
            }
            (CacheRoute::Upload(key), "POST") => {
                if let Some(size) = query_param(raw_url, "size").and_then(|s| s.parse::<usize>().ok()) {
                    if size > s3.max_object_bytes {
                        return Preflight::Done(api_err(413, "Cache object exceeds size limit"));
                    }
                }
                let obj_key = format!("v1/{vault_id}/{key}.bin");
                let url = s3.presign("PUT", &obj_key, now_secs);
                api_json(
                    200,
                    &serde_json::json!({
                        "mode": "presigned",
                        "url": url,
                        "expires_in": s3.presign_secs,
                        "max_bytes": s3.max_object_bytes,
                    }),
                )
            }
            _ => api_err(405, "Method not allowed"),
        });
    }

    if path != "/v1/sync" {
        return Preflight::Done(api_err(404, "Not found"));
    }

    let now = now_ms();
    let ip = client_ip_from(headers, remote_ip);
    let (vault_id, auth_hash) = match authorize_headers(headers, state, &ip, now) {
        Ok(ok) => ok,
        Err(resp) => return Preflight::Done(resp),
    };

    if method == "GET" {
        let since = query_param(raw_url, "since")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let device = query_param(raw_url, "device").filter(|s| !s.is_empty());

        let conn = state.db.lock().unwrap();
        let vault: Option<(String, i64)> = conn
            .query_row(
                "SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1",
                params![vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((stored_hash, head_seq)) = vault else {
            return Preflight::Done(api_json(
                200,
                &SyncGetResponse { head_seq: 0, snapshot: None, deltas: Vec::new() },
            ));
        };
        if !timing_safe_eq(&stored_hash, &auth_hash) {
            record_auth_failure(state, &ip, now);
            return Preflight::Done(api_err(401, "Wrong sync passphrase for this vault"));
        }
        clear_auth_failures(state, &ip);
        let res = load_snapshot_and_deltas(&conn, &vault_id, since, device.as_deref());
        if state.low_ram {
            let _ = conn.execute_batch("PRAGMA shrink_memory;");
        }
        return Preflight::Done(match res {
            Ok((snapshot, deltas)) => api_json(200, &SyncGetResponse { head_seq, snapshot, deltas }),
            Err(_) => api_err(500, "Database read error"),
        });
    }

    if method != "POST" {
        return Preflight::Done(api_err(405, "Method not allowed"));
    }

    if let Some(len) = body_len_hint {
        if len > state.max_body_bytes {
            return Preflight::Done(api_err(413, "Request body exceeds limit"));
        }
    }

    Preflight::NeedPostBody { vault_id, auth_hash, ip }
}

fn finish_post_sync(
    vault_id: String,
    auth_hash: String,
    ip: String,
    body_bytes: Vec<u8>,
    state: &AppState,
) -> ApiResponse {
    if body_bytes.len() > state.max_body_bytes {
        return api_err(413, "Request body exceeds limit");
    }
    let body: SyncPostRequest = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(_) => return api_err(400, "Invalid JSON body"),
    };
    // Free the raw upload buffer before loading or serializing any response snapshot.
    drop(body_bytes);
    let device_id = body.device_id.trim().to_string();
    if device_id.is_empty() || device_id.len() > 64 {
        return api_err(400, "Invalid device_id");
    }
    if body.deltas.len() > MAX_DELTAS_PER_BATCH {
        return api_err(413, "Too many deltas in one request");
    }
    for d in &body.deltas {
        if d.client_id.is_empty() || d.client_id.len() > 80 || d.cipher_b64.len() > MAX_DELTA_CHARS {
            return api_err(400, "Invalid delta payload");
        }
    }
    if let Some(s) = body.snapshot.as_ref() {
        if s.cipher_b64.len() > state.max_snapshot_chars {
            return api_err(413, "Snapshot exceeds limit");
        }
    }

    let now = now_ms();
    let since = body.since.max(0);
    let mut conn = state.db.lock().unwrap();
    let tx = match conn.transaction() {
        Ok(t) => t,
        Err(_) => return api_err(500, "Database transaction error"),
    };

    let existing_vault: Option<(String, i64)> = tx
        .query_row(
            "SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1",
            params![vault_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None);

    let (stored_hash, mut head_seq) = match existing_vault {
        Some(v) => v,
        None => {
            if let Some(allowed) = &state.allowed_vaults {
                if !allowed.contains(&vault_id) {
                    return api_err(403, "Vault not allowed on this server");
                }
            }
            if !state.allow_new_vaults {
                return api_err(403, "New vault creation is disabled on this server");
            }
            if state.max_vaults > 0 {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM vaults", [], |r| r.get(0))
                    .unwrap_or(0);
                if n as usize >= state.max_vaults {
                    return api_err(403, "Maximum vault limit reached on this server");
                }
            }
            let _ = tx.execute(
                "INSERT OR IGNORE INTO vaults (vault_id, auth_hash, head_seq, created_ms, updated_ms) VALUES (?1, ?2, 0, ?3, ?3)",
                params![vault_id, auth_hash, now],
            );
            match tx.query_row(
                "SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1",
                params![vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => v,
                Err(_) => return api_err(500, "Vault lookup error"),
            }
        }
    };
    if !timing_safe_eq(&stored_hash, &auth_hash) {
        record_auth_failure(state, &ip, now);
        return api_err(401, "Wrong sync passphrase for this vault");
    }
    clear_auth_failures(state, &ip);

    let mut acked = 0usize;
    let mut wrote = false;
    for d in &body.deltas {
        let seen: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM deltas WHERE vault_id = ?1 AND device_id = ?2 AND client_id = ?3",
                params![vault_id, device_id, d.client_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if seen.is_some() {
            acked += 1;
            continue;
        }
        head_seq += 1;
        acked += 1;
        wrote = true;
        let created = if d.created_ms > 0 { d.created_ms } else { now };
        if tx
            .execute(
                "INSERT INTO deltas (vault_id, seq, device_id, client_id, created_ms, cipher_b64) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![vault_id, head_seq, device_id, d.client_id, created, d.cipher_b64],
            )
            .is_err()
        {
            return api_err(500, "Database write error");
        }
    }

    if let Some(snap) = body.snapshot {
        head_seq += 1;
        wrote = true;
        let created = if snap.created_ms > 0 { snap.created_ms } else { now };
        if tx
            .execute(
                "INSERT OR REPLACE INTO snapshots (vault_id, seq, created_ms, cipher_b64) VALUES (?1, ?2, ?3, ?4)",
                params![vault_id, head_seq, created, snap.cipher_b64],
            )
            .is_err()
            || tx
                .execute(
                    "DELETE FROM deltas WHERE vault_id = ?1 AND seq < ?2",
                    params![vault_id, head_seq],
                )
                .is_err()
        {
            return api_err(500, "Snapshot write error");
        }
    }

    if wrote {
        let _ = tx.execute(
            "UPDATE vaults SET head_seq = ?1, updated_ms = ?2 WHERE vault_id = ?3",
            params![head_seq, now, vault_id],
        );
    }

    if tx.commit().is_err() {
        return api_err(500, "Commit failed");
    }

    let res = load_snapshot_and_deltas(&conn, &vault_id, since, Some(&device_id));
    if state.low_ram {
        let _ = conn.execute_batch("PRAGMA shrink_memory;");
    }
    match res {
        Ok((snapshot, deltas)) => api_json(200, &SyncPostResponse { head_seq, acked, snapshot, deltas }),
        Err(_) => api_err(500, "Database read error"),
    }
}

pub fn handle_request(mut req: Request, state: &AppState) {
    let raw_url = req.url().to_string();
    let method = match *req.method() {
        Method::Get => "GET",
        Method::Post => "POST",
        _ => "OTHER",
    };
    let headers = tiny_headers(&req);
    let remote_ip = req.remote_addr().map(|a| a.ip().to_string());
    let resp = match preflight_request(
        method,
        &raw_url,
        &headers,
        req.body_length(),
        remote_ip.as_deref(),
        state,
    ) {
        Preflight::Done(r) => r,
        Preflight::NeedPostBody { vault_id, auth_hash, ip } => {
            let mut body_bytes = Vec::new();
            if req
                .as_reader()
                .take((state.max_body_bytes + 1) as u64)
                .read_to_end(&mut body_bytes)
                .is_err()
            {
                api_err(400, "Unreadable request body")
            } else {
                finish_post_sync(vault_id, auth_hash, ip, body_bytes, state)
            }
        }
    };
    let _ = req.respond(into_tiny_response(resp));
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => default,
    }
}

pub fn serve_state(bind: &str, state: AppState) -> Result<(), String> {
    let server = Server::http(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    eprintln!(
        "holo-sync listening on http://{bind} (low_ram={}, max_body_kb={})",
        state.low_ram,
        state.max_body_bytes / 1024
    );
    for req in server.incoming_requests() {
        if state.low_ram {
            // Single-threaded in low-RAM mode: avoids per-request OS thread stacks since DB calls share a Mutex anyway.
            handle_request(req, &state);
        } else {
            let st = state.clone();
            let _ = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || handle_request(req, &st));
        }
    }
    Ok(())
}

#[cfg(feature = "cloudflare-tunnel")]
mod cf {
    use super::*;
    use futures_util::io::AsyncReadExt;
    use libcfd::{
        Body, EdgeConnector, EdgeOptions, HttpOrigin, HttpResponder, NamedTunnel, Origin,
        QuickTunnelOptions, RemoteConfiguration, Request as CfRequest, Response as CfResponse,
        Transport, Tunnel,
    };

    #[derive(Clone)]
    struct SyncOrigin {
        state: AppState,
    }

    fn cf_headers(headers: &http::HeaderMap) -> Vec<(String, String)> {
        headers
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_string(), s.to_string())))
            .collect()
    }

    fn into_cf_response(r: ApiResponse) -> CfResponse {
        let status = http::StatusCode::from_u16(r.status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        for (k, v) in r.headers {
            if let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                http::header::HeaderValue::from_str(&v),
            ) {
                headers.insert(name, val);
            }
        }
        CfResponse::new(status, headers, Body::from_bytes(r.body))
    }

    impl HttpOrigin for SyncOrigin {
        fn handle(&self, request: CfRequest, respond: HttpResponder) {
            let state = self.state.clone();
            tokio::spawn(async move {
                let method = match request.method {
                    http::Method::GET => "GET",
                    http::Method::POST => "POST",
                    _ => "OTHER",
                };
                let raw_url = request
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let headers = cf_headers(&request.headers);
                let len_hint = request.body.size_hint().map(|n| n as usize);

                let st_pre = state.clone();
                let pre = tokio::task::spawn_blocking(move || {
                    preflight_request(method, &raw_url, &headers, len_hint, None, &st_pre)
                })
                .await;

                let pre = match pre {
                    Ok(p) => p,
                    Err(_) => {
                        respond.send(into_cf_response(api_err(500, "Internal sync error")));
                        return;
                    }
                };

                let resp = match pre {
                    Preflight::Done(r) => r,
                    Preflight::NeedPostBody { vault_id, auth_hash, ip } => {
                        let max_body = state.max_body_bytes;
                        let mut body_bytes = Vec::new();
                        if request
                            .body
                            .take((max_body + 1) as u64)
                            .read_to_end(&mut body_bytes)
                            .await
                            .is_err()
                        {
                            api_err(400, "Unreadable request body")
                        } else {
                            let st_post = state.clone();
                            match tokio::task::spawn_blocking(move || {
                                finish_post_sync(vault_id, auth_hash, ip, body_bytes, &st_post)
                            })
                            .await
                            {
                                Ok(r) => r,
                                Err(_) => api_err(500, "Internal sync error"),
                            }
                        }
                    }
                };
                respond.send(into_cf_response(resp));
            });
        }
    }

    pub fn run_tunnel(
        token_or_path: Option<String>,
        quick: bool,
        transport_name: &str,
        state: AppState,
    ) -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;

        let transport = match transport_name.trim().to_ascii_lowercase().as_str() {
            "h2" | "http2" => Transport::H2,
            "quic" => Transport::Quic,
            _ => Transport::Auto,
        };

        rt.block_on(async move {
            let mut delay_secs = 5u64;
            loop {
                let step = async {
                    let (tunnel, label) = if let Some(ref spec) = token_or_path {
                        let path = Path::new(spec);
                        let named = if path.is_file() {
                            NamedTunnel::from_credentials_file(path)
                        } else {
                            NamedTunnel::from_token(spec)
                        }
                        .map_err(|e| format!("cloudflare tunnel credentials: {e}"))?;
                        let id = named.tunnel_identifier.clone();
                        (Tunnel::named(named), format!("named tunnel {id}"))
                    } else if quick {
                        let qt = libcfd::create_quick_tunnel(&QuickTunnelOptions::default())
                            .await
                            .map_err(|e| format!("create quick tunnel: {e}"))?;
                        let url = qt.url().to_string();
                        eprintln!("holo-sync cloudflare quick url: {url}");
                        (Tunnel::quick(qt), url)
                    } else {
                        return Ok(());
                    };

                    let on_cfg = Arc::new(move |cfg: RemoteConfiguration| {
                        for h in &cfg.hostnames {
                            eprintln!("holo-sync cloudflare routed: https://{h}");
                        }
                    });
                    eprintln!("holo-sync starting cloudflare edge connector ({label})");
                    let connector = EdgeConnector::new(EdgeOptions {
                        transport,
                        on_remote_configuration: Some(on_cfg),
                        ..EdgeOptions::default()
                    });
                    let shutdown = async {
                        let _ = tokio::signal::ctrl_c().await;
                    };
                    connector
                        .run(tunnel, Origin::http(SyncOrigin { state: state.clone() }), shutdown)
                        .await
                        .map_err(|e| format!("cloudflare tunnel error: {e}"))
                };

                match step.await {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        if token_or_path.is_some() && err.starts_with("cloudflare tunnel credentials:") {
                            return Err(err);
                        }
                        eprintln!("holo-sync {err}; retrying in {delay_secs}s");
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(delay_secs)) => {}
                            _ = tokio::signal::ctrl_c() => return Ok(()),
                        }
                        delay_secs = (delay_secs * 2).min(60);
                    }
                }
            }
        })
    }
}

#[cfg(feature = "tailscale-mesh")]
mod ts {
    use super::*;
    use mesh::driver::{Config, Limits, MeshError, Node};
    use mesh::keys::NodeIdentity;
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

    const MAX_HEADER_BYTES: usize = 16 * 1024;
    const HTTP_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    pub fn load_or_create_identity(path: &Path) -> Result<NodeIdentity, String> {
        if path.is_file() {
            let bytes = std::fs::read(path)
                .map_err(|e| format!("read tailscale identity {}: {e}", path.display()))?;
            return serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse tailscale identity {}: {e}", path.display()));
        }
        let identity = NodeIdentity::generate();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
            }
        }
        let json = serde_json::to_vec_pretty(&identity)
            .map_err(|e| format!("serialize tailscale identity: {e}"))?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("create tailscale identity {}: {e}", path.display()))?;
            f.write_all(&json)
                .map_err(|e| format!("write tailscale identity {}: {e}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, &json)
                .map_err(|e| format!("write tailscale identity {}: {e}", path.display()))?;
        }
        Ok(identity)
    }

    fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            307 => "Temporary Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            _ => "OK",
        }
    }

    async fn write_api_response<W: AsyncWrite + Unpin>(
        writer: &mut W,
        resp: ApiResponse,
    ) -> std::io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n",
            resp.status,
            reason_phrase(resp.status),
            resp.body.len()
        );
        for (k, v) in &resp.headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes()).await?;
        writer.write_all(&resp.body).await?;
        writer.flush().await
    }

    async fn read_header_block<R: AsyncRead + Unpin>(
        reader: &mut R,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, ApiResponse> {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                let leftover = buf[end..].to_vec();
                buf.truncate(pos);
                return Ok(Some((buf, leftover)));
            }
            if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                let end = pos + 2;
                let leftover = buf[end..].to_vec();
                buf.truncate(pos);
                return Ok(Some((buf, leftover)));
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(api_err(431, "Headers too large"));
            }
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|_| api_err(400, "Unreadable HTTP request"))?;
            if n == 0 {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Err(api_err(400, "Incomplete HTTP request"))
                };
            }
            let take = n.min(MAX_HEADER_BYTES - buf.len());
            buf.extend_from_slice(&tmp[..take]);
            if take < n {
                return Err(api_err(431, "Headers too large"));
            }
        }
    }

    async fn read_chunked_body<R: AsyncRead + Unpin>(
        reader: R,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ApiResponse> {
        let mut br = BufReader::new(reader);
        let mut out = Vec::new();
        loop {
            let mut line = String::new();
            let n = br
                .read_line(&mut line)
                .await
                .map_err(|_| api_err(400, "Invalid chunked encoding"))?;
            if n == 0 {
                return Err(api_err(400, "Unexpected EOF in chunked body"));
            }
            let size_hex = line
                .trim_end_matches(&['\r', '\n'][..])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| api_err(400, "Invalid chunk size"))?;
            if size == 0 {
                loop {
                    let mut trailer = String::new();
                    let tn = br
                        .read_line(&mut trailer)
                        .await
                        .map_err(|_| api_err(400, "Invalid chunked trailer"))?;
                    if tn == 0 || trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                return Ok(out);
            }
            if out.len().saturating_add(size) > max_bytes {
                return Err(api_err(413, "Request body exceeds limit"));
            }
            let start = out.len();
            out.resize(start + size, 0);
            br.read_exact(&mut out[start..])
                .await
                .map_err(|_| api_err(400, "Truncated HTTP chunk"))?;
            let mut crlf = [0u8; 1];
            br.read_exact(&mut crlf)
                .await
                .map_err(|_| api_err(400, "Missing chunk terminator"))?;
            if crlf[0] == b'\r' {
                br.read_exact(&mut crlf)
                    .await
                    .map_err(|_| api_err(400, "Missing chunk LF"))?;
            }
            if crlf[0] != b'\n' {
                return Err(api_err(400, "Invalid chunk terminator"));
            }
        }
    }

    pub async fn serve_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        remote_ip: Option<&str>,
        state: AppState,
    ) {
        let header_res = tokio::time::timeout(HTTP_IO_TIMEOUT, read_header_block(&mut stream)).await;
        let (head_bytes, leftover) = match header_res {
            Ok(Ok(Some(v))) => v,
            Ok(Ok(None)) => return,
            Ok(Err(resp)) => {
                let _ = write_api_response(&mut stream, resp).await;
                let _ = stream.shutdown().await;
                return;
            }
            Err(_) => {
                let _ = write_api_response(&mut stream, api_err(408, "Request timeout")).await;
                let _ = stream.shutdown().await;
                return;
            }
        };

        let head_str = match std::str::from_utf8(&head_bytes) {
            Ok(s) => s,
            Err(_) => {
                let _ = write_api_response(&mut stream, api_err(400, "Invalid HTTP headers")).await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        let mut lines = head_str.split('\n').map(|l| l.trim_end_matches('\r'));
        let Some(req_line) = lines.next() else {
            let _ = write_api_response(&mut stream, api_err(400, "Empty HTTP request")).await;
            let _ = stream.shutdown().await;
            return;
        };
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(raw_url), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
            let _ = write_api_response(&mut stream, api_err(400, "Malformed HTTP request line")).await;
            let _ = stream.shutdown().await;
            return;
        };
        if !version.starts_with("HTTP/1.") {
            let _ = write_api_response(&mut stream, api_err(400, "Unsupported HTTP version")).await;
            let _ = stream.shutdown().await;
            return;
        }

        let mut headers = Vec::new();
        let mut content_len: Option<usize> = None;
        let mut is_chunked = false;
        let mut expect_continue = false;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((name, val)) = line.split_once(':') else {
                let _ = write_api_response(&mut stream, api_err(400, "Malformed HTTP header")).await;
                let _ = stream.shutdown().await;
                return;
            };
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                match val.parse::<usize>() {
                    Ok(n) => content_len = Some(n),
                    Err(_) => {
                        let _ = write_api_response(&mut stream, api_err(400, "Invalid Content-Length")).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("expect")
                && val.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
            headers.push((name.to_string(), val.to_string()));
        }

        let resp = match preflight_request(method, raw_url, &headers, content_len, remote_ip, &state) {
            Preflight::Done(r) => r,
            Preflight::NeedPostBody { vault_id, auth_hash, ip } => {
                if expect_continue {
                    let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                    let _ = stream.flush().await;
                }
                let max_body = state.max_body_bytes;
                let (mut rd, mut wr) = tokio::io::split(stream);
                let mut chained = AsyncReadExt::chain(std::io::Cursor::new(leftover), &mut rd);
                let body_res = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
                    if is_chunked {
                        read_chunked_body(&mut chained, max_body).await
                    } else if let Some(len) = content_len {
                        if len > max_body {
                            return Err(api_err(413, "Request body exceeds limit"));
                        }
                        let mut body = vec![0u8; len];
                        chained
                            .read_exact(&mut body)
                            .await
                            .map_err(|_| api_err(400, "Incomplete request body"))?;
                        Ok(body)
                    } else {
                        Ok(Vec::new())
                    }
                })
                .await;
                let r = match body_res {
                    Ok(Ok(body_bytes)) => {
                        let st_post = state.clone();
                        match tokio::task::spawn_blocking(move || {
                            finish_post_sync(vault_id, auth_hash, ip, body_bytes, &st_post)
                        })
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => api_err(500, "Internal sync error"),
                        }
                    }
                    Ok(Err(err_resp)) => err_resp,
                    Err(_) => api_err(408, "Request body timeout"),
                };
                let _ = write_api_response(&mut wr, r).await;
                let _ = wr.shutdown().await;
                return;
            }
        };

        let _ = write_api_response(&mut stream, resp).await;
        let _ = stream.shutdown().await;
    }

    pub fn run_tailscale(
        control_url: String,
        hostname: String,
        auth_key: Option<String>,
        identity_path: PathBuf,
        port: u16,
        state: AppState,
    ) -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;

        let identity = load_or_create_identity(&identity_path)?;

        rt.block_on(async move {
            let mut delay_secs = 5u64;
            let mut last_login_url: Option<String> = None;
            loop {
                let cfg = Config {
                    control_url: control_url.clone(),
                    identity: identity.clone(),
                    auth_key: auth_key.clone(),
                    hostname: hostname.clone(),
                    ephemeral: false,
                    tags: Vec::new(),
                    direct: true,
                    limits: if state.low_ram { Limits::small() } else { Limits::default() },
                };

                match Node::start(cfg).await {
                    Ok(node) => {
                        delay_secs = 5;
                        last_login_url = None;
                        let addrs: Vec<String> = node
                            .addresses()
                            .iter()
                            .map(|ip| match ip {
                                std::net::IpAddr::V4(v4) => format!("http://{v4}:{port}"),
                                std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
                            })
                            .collect();
                        eprintln!(
                            "holo-sync tailscale connected as '{hostname}' ({})",
                            addrs.join(", ")
                        );
                        match node.listen(port) {
                            Ok(mut listener) => loop {
                                tokio::select! {
                                    accepted = listener.accept() => match accepted {
                                        Ok((stream, remote)) => {
                                            let st = state.clone();
                                            let remote_ip = remote.ip().to_string();
                                            tokio::spawn(async move {
                                                serve_http_stream(stream, Some(&remote_ip), st).await;
                                            });
                                        }
                                        Err(err) => {
                                            eprintln!("holo-sync tailscale accept error: {err}");
                                            break;
                                        }
                                    },
                                    _ = tokio::signal::ctrl_c() => return Ok(()),
                                }
                            },
                            Err(err) => {
                                eprintln!("holo-sync tailscale listen(:{port}) error: {err}");
                            }
                        }
                    }
                    Err(MeshError::NeedsLogin(Some(url))) => {
                        if last_login_url.as_deref() != Some(url.as_str()) {
                            eprintln!(
                                "holo-sync tailscale needs authorization; open: {url} (or set SYNC_TS_AUTH_KEY)"
                            );
                            last_login_url = Some(url);
                        }
                    }
                    Err(MeshError::NeedsLogin(None)) => {
                        eprintln!("holo-sync tailscale needs authorization; set SYNC_TS_AUTH_KEY");
                    }
                    Err(err) => {
                        eprintln!("holo-sync tailscale error: {err}; retrying in {delay_secs}s");
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(delay_secs)) => {}
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                }
                delay_secs = (delay_secs * 2).min(60);
            }
        })
    }
}

fn main() {
    let bind = std::env::var("SYNC_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_string());
    let db_path: PathBuf = std::env::var("SYNC_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data/holo-sync.db"));
    let access_key = std::env::var("SYNC_ACCESS_KEY").ok().filter(|s| !s.is_empty());
    let low_ram = env_bool("SYNC_LOW_RAM", false);
    let allow_new_vaults = match std::env::var("SYNC_ALLOW_NEW_VAULTS") {
        Ok(_) => env_bool("SYNC_ALLOW_NEW_VAULTS", true),
        Err(_) => true,
    };
    let max_vaults = std::env::var("SYNC_MAX_VAULTS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let allowed_vaults = std::env::var("SYNC_ALLOWED_VAULTS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty())
                .collect::<HashSet<String>>()
        })
        .filter(|set| !set.is_empty());

    let cache_kib = std::env::var("SYNC_CACHE_KIB")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(if low_ram { 256 } else { 2048 });
    let journal_mode = match std::env::var("SYNC_JOURNAL_MODE")
        .unwrap_or_else(|_| if low_ram { "delete".into() } else { "wal".into() })
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "WAL" => "WAL",
        "TRUNCATE" => "TRUNCATE",
        _ => "DELETE",
    };
    let max_body_bytes = std::env::var("SYNC_MAX_BODY_KB")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|kb| kb.saturating_mul(1024).max(64 * 1024))
        .unwrap_or(if low_ram { LOW_RAM_MAX_BODY_BYTES } else { DEFAULT_MAX_BODY_BYTES });
    let max_snapshot_chars = std::env::var("SYNC_MAX_SNAPSHOT_KB")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|kb| kb.saturating_mul(1024).max(64 * 1024))
        .unwrap_or(if low_ram { LOW_RAM_MAX_SNAPSHOT_CHARS } else { DEFAULT_MAX_SNAPSHOT_CHARS });

    let conn = open_db_with_tuning(&db_path, DbTuning { low_ram, cache_kib, journal_mode })
        .expect("failed to open sync sqlite db");
    let mut state = AppState::new(conn, access_key);
    state.allow_new_vaults = allow_new_vaults;
    state.max_vaults = max_vaults;
    state.allowed_vaults = allowed_vaults;
    let cache_s3 = match s3::S3CacheConfig::from_env() {
        Ok(c) => c.map(Arc::new),
        Err(e) => {
            eprintln!("holo-sync invalid S3/R2 cache config: {e}");
            std::process::exit(1);
        }
    };
    state.low_ram = low_ram;
    state.max_body_bytes = max_body_bytes;
    state.max_snapshot_chars = max_snapshot_chars;
    if cache_s3.is_some() {
        eprintln!("holo-sync cloud cache: S3/R2 presigned redirect enabled");
    }
    state.cache_s3 = cache_s3;

    let cf_token = std::env::var("SYNC_CF_TOKEN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let cf_quick = env_bool("SYNC_CF_QUICK", false);
    let cf_transport = std::env::var("SYNC_CF_TRANSPORT").unwrap_or_else(|_| "auto".to_string());
    let cf_enabled = cf_token.is_some() || cf_quick;

    let ts_auth_key = std::env::var("SYNC_TS_AUTH_KEY").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let ts_control_url = std::env::var("SYNC_TS_CONTROL_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ts_enabled = env_bool("SYNC_TS_ENABLED", false) || ts_auth_key.is_some() || ts_control_url.is_some();
    let ts_control_url = ts_control_url.unwrap_or_else(|| "https://controlplane.tailscale.com".to_string());
    let ts_hostname = std::env::var("SYNC_TS_HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "holo-sync".to_string());
    let ts_port: u16 = std::env::var("SYNC_TS_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .or_else(|| bind.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()))
        .unwrap_or(8787);
    let ts_identity_path: PathBuf = std::env::var("SYNC_TS_IDENTITY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| db_path.with_file_name("tailscale-identity.json"));

    let bind_disabled = matches!(
        bind.trim().to_ascii_lowercase().as_str(),
        "" | "none" | "off"
    );

    if cf_enabled {
        #[cfg(feature = "cloudflare-tunnel")]
        {
            if bind_disabled && !ts_enabled {
                if let Err(e) = cf::run_tunnel(cf_token, cf_quick, &cf_transport, state) {
                    eprintln!("holo-sync error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            let st_cf = state.clone();
            let _ = std::thread::Builder::new()
                .name("cf-tunnel".into())
                .stack_size(512 * 1024)
                .spawn(move || {
                    if let Err(e) = cf::run_tunnel(cf_token, cf_quick, &cf_transport, st_cf) {
                        eprintln!("holo-sync cloudflare tunnel error: {e}");
                    }
                });
        }
        #[cfg(not(feature = "cloudflare-tunnel"))]
        {
            let _ = (cf_token, cf_quick, cf_transport);
            eprintln!("holo-sync error: SYNC_CF_TOKEN / SYNC_CF_QUICK requires building with --features cloudflare-tunnel");
            std::process::exit(1);
        }
    }

    if ts_enabled {
        #[cfg(feature = "tailscale-mesh")]
        {
            if bind_disabled {
                if let Err(e) = ts::run_tailscale(
                    ts_control_url,
                    ts_hostname,
                    ts_auth_key,
                    ts_identity_path,
                    ts_port,
                    state,
                ) {
                    eprintln!("holo-sync error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            let st_ts = state.clone();
            let _ = std::thread::Builder::new()
                .name("tailscale-mesh".into())
                .stack_size(512 * 1024)
                .spawn(move || {
                    if let Err(e) = ts::run_tailscale(
                        ts_control_url,
                        ts_hostname,
                        ts_auth_key,
                        ts_identity_path,
                        ts_port,
                        st_ts,
                    ) {
                        eprintln!("holo-sync tailscale error: {e}");
                    }
                });
        }
        #[cfg(not(feature = "tailscale-mesh"))]
        {
            let _ = (ts_auth_key, ts_control_url, ts_hostname, ts_port, ts_identity_path);
            eprintln!("holo-sync error: SYNC_TS_* requires building with --features tailscale-mesh");
            std::process::exit(1);
        }
    }

    if !bind_disabled {
        if let Err(e) = serve_state(&bind, state) {
            eprintln!("holo-sync error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sync_and_snapshot_restore() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let conn = open_db_in_memory().unwrap();
        let state = AppState::new(conn, None);
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let st = state.clone();
                std::thread::spawn(move || handle_request(req, &st));
            }
        });

        let vault = "b".repeat(32);
        let auth = "Bearer tok-abcdef0123456789";

        // 1. Push delta + snapshot from phone A
        let r1 = tiny_http_post_json(
            &format!("http://{addr}/v1/sync"),
            &vault,
            auth,
            r#"{"device_id":"ios-1","since":0,"deltas":[{"client_id":"c1","created_ms":100,"cipher_b64":"C1"}],"snapshot":{"created_ms":100,"cipher_b64":"SNAP1"}}"#,
        );
        assert_eq!(r1.0, 200);
        let j1: SyncPostResponse = serde_json::from_str(&r1.1).unwrap();
        assert_eq!(j1.head_seq, 2);
        assert_eq!(j1.acked, 1);

        // 2. Push delta from desktop B
        let r2 = tiny_http_post_json(
            &format!("http://{addr}/v1/sync"),
            &vault,
            auth,
            r#"{"device_id":"desk-1","since":0,"deltas":[{"client_id":"c2","created_ms":200,"cipher_b64":"C2"}]}"#,
        );
        assert_eq!(r2.0, 200);
        let j2: SyncPostResponse = serde_json::from_str(&r2.1).unwrap();
        assert_eq!(j2.head_seq, 3);
        assert_eq!(j2.snapshot.unwrap().cipher_b64, "SNAP1");

        // 3. New device C restores with GET ?since=0
        let r3 = tiny_http_get(&format!("http://{addr}/v1/sync?since=0"), &vault, auth);
        assert_eq!(r3.0, 200);
        let j3: SyncGetResponse = serde_json::from_str(&r3.1).unwrap();
        assert_eq!(j3.head_seq, 3);
        assert_eq!(j3.snapshot.unwrap().cipher_b64, "SNAP1");
        assert_eq!(j3.deltas.len(), 1);
        assert_eq!(j3.deltas[0].seq, 3);

        // 4. Wrong token fails with 401
        let bad = tiny_http_get(&format!("http://{addr}/v1/sync?since=0"), &vault, "Bearer wrong-token-00000000");
        assert_eq!(bad.0, 401);
    }

    #[test]
    fn attacker_with_access_key_cannot_read_corrupt_oom_or_flood_vaults() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let conn = open_db_in_memory().unwrap();
        let mut state = AppState::new(conn, Some("shared-api-key".into()));
        state.max_vaults = 1;
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let st = state.clone();
                std::thread::spawn(move || handle_request(req, &st));
            }
        });

        let api_headers = [("X-Holo-Access", "shared-api-key")];
        let victim_vault = "c".repeat(32);
        let victim_auth = "Bearer victim-secret-token-0123456";
        let attacker_auth = "Bearer attacker-secret-token-987654";

        // Victim seeds snapshot + delta
        let r1 = tiny_http_req(
            "POST",
            &format!("http://{addr}/v1/sync"),
            &victim_vault,
            victim_auth,
            &api_headers,
            Some(r#"{"device_id":"phone","since":0,"deltas":[{"client_id":"v1","created_ms":1,"cipher_b64":"SECRET_DELTA"}],"snapshot":{"created_ms":1,"cipher_b64":"SECRET_SNAP"}}"#),
        );
        assert_eq!(r1.0, 200);

        // Attacker WITH valid API key cannot read or overwrite victim's vault
        let steal = tiny_http_req("GET", &format!("http://{addr}/v1/sync?since=0"), &victim_vault, attacker_auth, &api_headers, None);
        assert_eq!(steal.0, 401);
        assert!(!steal.1.contains("SECRET_"));

        let corrupt = tiny_http_req(
            "POST",
            &format!("http://{addr}/v1/sync"),
            &victim_vault,
            attacker_auth,
            &api_headers,
            Some(r#"{"device_id":"evil","since":0,"deltas":[],"snapshot":{"created_ms":2,"cipher_b64":"WIPED"}}"#),
        );
        assert_eq!(corrupt.0, 401);

        // Verify victim data is untouched
        let check = tiny_http_req("GET", &format!("http://{addr}/v1/sync?since=0"), &victim_vault, victim_auth, &api_headers, None);
        assert_eq!(check.0, 200);
        let jr: SyncGetResponse = serde_json::from_str(&check.1).unwrap();
        assert_eq!(jr.snapshot.unwrap().cipher_b64, "SECRET_SNAP");

        // Attacker WITH valid API key cannot create a spam vault past max_vaults
        let junk_vault = "d".repeat(32);
        let spam = tiny_http_req(
            "POST",
            &format!("http://{addr}/v1/sync"),
            &junk_vault,
            attacker_auth,
            &api_headers,
            Some(r#"{"device_id":"bot","since":0,"deltas":[],"snapshot":{"created_ms":2,"cipher_b64":"SPAM"}}"#),
        );
        assert_eq!(spam.0, 403);

        // Attacker WITH valid API key sending > DEFAULT_MAX_BODY_BYTES gets 413 cleanly without OOM
        let huge = "X".repeat(DEFAULT_MAX_BODY_BYTES + 1024);
        let oom = tiny_http_req(
            "POST",
            &format!("http://{addr}/v1/sync"),
            &victim_vault,
            victim_auth,
            &api_headers,
            Some(&huge),
        );
        assert_eq!(oom.0, 413);

        // Brute-forcing auth failures triggers 429 rate limiting
        let mut hit_429 = false;
        for i in 0..12 {
            let attempt = tiny_http_req(
                "GET",
                &format!("http://{addr}/v1/sync?since=0"),
                &victim_vault,
                &format!("Bearer brute-guess-{i}-0000000000"),
                &api_headers,
                None,
            );
            if attempt.0 == 429 {
                hit_429 = true;
                break;
            }
        }
        assert!(hit_429, "repeated wrong Bearer tokens must trigger 429 rate limiting");
    }

    #[test]
    fn low_ram_mode_uses_delete_journal_and_caps_body_at_2mib() {
        let dir = std::env::temp_dir().join(format!("holo-sync-lowram-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("sync.db");
        let conn = open_db_with_tuning(
            &db_path,
            DbTuning { low_ram: true, cache_kib: 256, journal_mode: "DELETE" },
        )
        .unwrap();
        let mut state = AppState::new(conn, None);
        state.low_ram = true;
        state.max_body_bytes = LOW_RAM_MAX_BODY_BYTES;
        state.max_snapshot_chars = LOW_RAM_MAX_SNAPSHOT_CHARS;

        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                handle_request(req, &state);
            }
        });

        let vault = "e".repeat(32);
        let auth = "Bearer lowram-token-0123456789";
        let ok = tiny_http_post_json(
            &format!("http://{addr}/v1/sync"),
            &vault,
            auth,
            r#"{"device_id":"r1","since":0,"deltas":[{"client_id":"d1","created_ms":1,"cipher_b64":"AQID"}]}"#,
        );
        assert_eq!(ok.0, 200);
        assert!(!dir.join("sync.db-wal").exists(), "DELETE mode leaves no persistent -wal file on small flash");

        let over = "X".repeat(LOW_RAM_MAX_BODY_BYTES + 512);
        let rej = tiny_http_post_json(&format!("http://{addr}/v1/sync"), &vault, auth, &over);
        assert_eq!(rej.0, 413);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tiny_http_req(
        method: &str,
        url: &str,
        vault: &str,
        auth: &str,
        extra: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        let rest = url.strip_prefix("http://").unwrap();
        let (host, path) = rest.split_once('/').unwrap();
        let mut s = std::net::TcpStream::connect(host).unwrap();
        use std::io::{Read, Write};
        let mut extra_hdrs = String::new();
        for (k, v) in extra {
            extra_hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            write!(
                s,
                "{method} /{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\n{extra_hdrs}Connection: close\r\n\r\n",
                b.len()
            )
            .unwrap();
            let _ = s.write_all(b.as_bytes());
        } else {
            write!(
                s,
                "{method} /{path} HTTP/1.1\r\nHost: {host}\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\n{extra_hdrs}Connection: close\r\n\r\n"
            )
            .unwrap();
        }
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        parse_http_reply(&raw)
    }

    fn tiny_http_get(url: &str, vault: &str, auth: &str) -> (u16, String) {
        let rest = url.strip_prefix("http://").unwrap();
        let (host, path) = rest.split_once('/').unwrap();
        let mut s = std::net::TcpStream::connect(host).unwrap();
        use std::io::{Read, Write};
        write!(
            s,
            "GET /{path} HTTP/1.1\r\nHost: {host}\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        parse_http_reply(&raw)
    }

    fn tiny_http_post_json(url: &str, vault: &str, auth: &str, body: &str) -> (u16, String) {
        let rest = url.strip_prefix("http://").unwrap();
        let (host, path) = rest.split_once('/').unwrap();
        let mut s = std::net::TcpStream::connect(host).unwrap();
        use std::io::{Read, Write};
        write!(
            s,
            "POST /{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        parse_http_reply(&raw)
    }

    fn parse_http_reply(raw: &str) -> (u16, String) {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let code = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, body.to_string())
    }

    #[cfg(feature = "tailscale-mesh")]
    #[test]
    fn tailscale_http_stream_roundtrip_and_chunked_and_limits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let conn = open_db_with_tuning(
            Path::new(":memory:"),
            DbTuning { low_ram: true, cache_kib: 256, journal_mode: "DELETE" },
        )
        .unwrap();
        let mut st = AppState::new(conn, Some("gate-secret".to_string()));
        st.low_ram = true;
        st.max_body_bytes = 256;

        let vault = "0123456789abcdef0123456789abcdef";
        let auth = "Bearer tok_tailscale_mesh_1234";

        let call = |req_bytes: Vec<u8>| {
            let st_c = st.clone();
            rt.block_on(async move {
                let (mut client, server) = tokio::io::duplex(4096);
                let srv = tokio::spawn(async move {
                    ts::serve_http_stream(server, Some("100.64.0.2"), st_c).await;
                });
                client.write_all(&req_bytes).await.unwrap();
                client.shutdown().await.unwrap();
                let mut raw = String::new();
                client.read_to_string(&mut raw).await.unwrap();
                srv.await.unwrap();
                parse_http_reply(&raw)
            })
        };

        let (c_health, b_health) = call(
            b"GET /v1/health HTTP/1.1\r\nHost: ts\r\n\r\n".to_vec(),
        );
        assert_eq!(c_health, 200);
        assert!(b_health.contains("\"ok\":true"));

        let (c_forbidden, _) = call(format!(
            "POST /v1/sync HTTP/1.1\r\nHost: ts\r\nContent-Length: 2\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\n\r\n{{}}"
        ).into_bytes());
        assert_eq!(c_forbidden, 403);

        let body1 = r#"{"device_id":"ph","since":0,"deltas":[{"client_id":"d1","created_ms":1,"cipher_b64":"AQID"}]}"#;
        let (c_post, b_post) = call(format!(
            "POST /v1/sync HTTP/1.1\r\nHost: ts\r\nX-Holo-Access: gate-secret\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n{body1}",
            body1.len()
        ).into_bytes());
        assert_eq!(c_post, 200, "post: {b_post}");
        assert!(b_post.contains("\"head_seq\":1"));

        let body2 = r#"{"device_id":"pc","since":0,"deltas":[{"client_id":"d2","created_ms":2,"cipher_b64":"BAUG"}]}"#;
        let chunked = format!("{:x}\r\n{body2}\r\n0\r\n\r\n", body2.len());
        let (c_chunk, b_chunk) = call(format!(
            "POST /v1/sync HTTP/1.1\r\nHost: ts\r\nX-Holo-Access: gate-secret\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\n\r\n{chunked}"
        ).into_bytes());
        assert_eq!(c_chunk, 200, "chunked: {b_chunk}");
        assert!(b_chunk.contains("\"head_seq\":2"));

        let over = format!(r#"{{"device_id":"pc","since":0,"snapshot":{{"base_seq":0,"cipher_b64":"{}"}}}}"#, "A".repeat(300));
        let over_chunk = format!("{:x}\r\n{over}\r\n0\r\n\r\n", over.len());
        let (c_over, _) = call(format!(
            "POST /v1/sync HTTP/1.1\r\nHost: ts\r\nX-Holo-Access: gate-secret\r\nX-Holo-Vault: {vault}\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\n\r\n{over_chunk}"
        ).into_bytes());
        assert_eq!(c_over, 413);
    }

    #[test]
    fn cloud_cache_presigned_endpoints_enforce_vault_auth_and_size() {
        let conn = open_db_in_memory().unwrap();
        let mut state = AppState::new(conn, None);
        let s3 = s3::S3CacheConfig::new(
            "https://acct.r2.cloudflarestorage.com",
            "holo-cache",
            "auto",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            1024 * 1024,
            60,
        )
        .unwrap();
        state.cache_s3 = Some(Arc::new(s3));

        // 1. Health advertises cloud_cache: true
        let h = match preflight_request("GET", "/v1/health", &[], None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(h.status, 200);
        let h_str = String::from_utf8(h.body).unwrap();
        assert!(h_str.contains("\"cloud_cache\":true"), "health: {h_str}");

        let vault = "0123456789abcdef0123456789abcdef";
        let auth = "Bearer valid-vault-token-1234567890";
        let key = "a".repeat(64);
        let hdrs = vec![
            ("X-Holo-Vault".to_string(), vault.to_string()),
            ("Authorization".to_string(), auth.to_string()),
        ];

        // 2. Uninitialized vault rejected with 401
        let uninit = match preflight_request("GET", &format!("/v1/cache/{key}"), &hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(uninit.status, 401);

        // Initialize vault via normal sync POST
        let body = br#"{"device_id":"d1","since":0,"deltas":[]}"#.to_vec();
        let init_resp = finish_post_sync(
            vault.to_string(),
            sha256_hex("valid-vault-token-1234567890"),
            "127.0.0.1".to_string(),
            body,
            &state,
        );
        assert_eq!(init_resp.status, 200);

        // 3. Invalid cache key rejected with 400
        let bad_key = match preflight_request("GET", "/v1/cache/not-a-hex-key", &hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(bad_key.status, 400);

        // 4. Valid GET returns 307 redirect to presigned R2 URL
        let get_r = match preflight_request("GET", &format!("/v1/cache/{key}"), &hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(get_r.status, 307);
        let loc = get_r.headers.iter().find(|(k, _)| k == "Location").map(|(_, v)| v.as_str()).unwrap();
        assert!(loc.starts_with(&format!("https://acct.r2.cloudflarestorage.com/holo-cache/v1/{vault}/{key}.bin?")));
        assert!(loc.contains("X-Amz-Signature="));

        // 5. Valid POST upload returns presigned PUT JSON; oversize returns 413
        let up_r = match preflight_request("POST", &format!("/v1/cache/{key}/upload?size=1024"), &hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(up_r.status, 200);
        let up_v: serde_json::Value = serde_json::from_slice(&up_r.body).unwrap();
        assert_eq!(up_v["mode"], "presigned");
        assert!(up_v["url"].as_str().unwrap().contains("X-Amz-Signature="));

        let big_r = match preflight_request("POST", &format!("/v1/cache/{key}/upload?size=99999999"), &hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(big_r.status, 413);

        // 6. Wrong passphrase rejected with 401
        let wrong_hdrs = vec![
            ("X-Holo-Vault".to_string(), vault.to_string()),
            ("Authorization".to_string(), "Bearer wrong-token-00000000000000".to_string()),
        ];
        let bad_auth = match preflight_request("GET", &format!("/v1/cache/{key}"), &wrong_hdrs, None, Some("127.0.0.1"), &state) {
            Preflight::Done(r) => r,
            _ => panic!("expected Done"),
        };
        assert_eq!(bad_auth.status, 401);
    }
}
