use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const SCHEMA_SQL: &str = include_str!("../../schema.sql");
const MAX_SNAPSHOT_CHARS: usize = 16_000_000;
const MAX_DELTA_CHARS: usize = 1_000_000;
const MAX_DELTAS_PER_BATCH: usize = 500;

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Connection>>,
    access_key: Option<String>,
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

fn header_value(req: &Request, name: &str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

fn json_response<T: Serialize>(status: u16, val: &T) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::from_data(body)
        .with_status_code(StatusCode(status))
        .with_header(Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
}

fn err_response(status: u16, msg: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    json_response(status, &ErrorBody { error: msg })
}

pub fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(path)?;
    configure_conn(&conn)?;
    Ok(conn)
}

pub fn open_db_in_memory() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    configure_conn(&conn)?;
    Ok(conn)
}

fn configure_conn(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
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

fn authorize(req: &Request, state: &AppState) -> Result<(String, String), Response<std::io::Cursor<Vec<u8>>>> {
    if let Some(required) = state.access_key.as_deref().filter(|k| !k.is_empty()) {
        let provided = header_value(req, "x-holo-access").unwrap_or_default();
        if !timing_safe_eq(&provided, required) {
            return Err(err_response(403, "Invalid server access key"));
        }
    }
    let vault_id = header_value(req, "x-holo-vault")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !valid_vault_id(&vault_id) {
        return Err(err_response(400, "Missing or invalid X-Holo-Vault header"));
    }
    let auth = header_value(req, "authorization").unwrap_or_default();
    let token = auth.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
    if token.len() < 16 {
        return Err(err_response(401, "Missing Bearer token"));
    }
    Ok((vault_id, sha256_hex(token)))
}

pub fn handle_request(mut req: Request, state: &AppState) {
    let raw_url = req.url().to_string();
    let path = raw_url.split('?').next().unwrap_or("/").trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };

    if *req.method() == Method::Get && (path == "/v1/health" || path == "/") {
        let _ = req.respond(json_response(
            200,
            &serde_json::json!({ "ok": true, "server": "holo-sync", "backend": "sqlite-rust", "version": 1 }),
        ));
        return;
    }

    if path != "/v1/sync" {
        let _ = req.respond(err_response(404, "Not found"));
        return;
    }

    let (vault_id, auth_hash) = match authorize(&req, state) {
        Ok(ok) => ok,
        Err(resp) => {
            let _ = req.respond(resp);
            return;
        }
    };

    if *req.method() == Method::Get {
        let since = query_param(&raw_url, "since")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let device = query_param(&raw_url, "device").filter(|s| !s.is_empty());

        let conn = state.db.lock().unwrap();
        let vault: Option<(String, i64)> = conn
            .query_row(
                "SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1",
                params![vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((stored_hash, head_seq)) = vault else {
            let _ = req.respond(json_response(
                200,
                &SyncGetResponse { head_seq: 0, snapshot: None, deltas: Vec::new() },
            ));
            return;
        };
        if !timing_safe_eq(&stored_hash, &auth_hash) {
            let _ = req.respond(err_response(401, "Wrong sync passphrase for this vault"));
            return;
        }
        match load_snapshot_and_deltas(&conn, &vault_id, since, device.as_deref()) {
            Ok((snapshot, deltas)) => {
                let _ = req.respond(json_response(200, &SyncGetResponse { head_seq, snapshot, deltas }));
            }
            Err(_) => {
                let _ = req.respond(err_response(500, "Database read error"));
            }
        }
        return;
    }

    if *req.method() != Method::Post {
        let _ = req.respond(err_response(405, "Method not allowed"));
        return;
    }

    let mut body_str = String::new();
    if req.as_reader().read_to_string(&mut body_str).is_err() {
        let _ = req.respond(err_response(400, "Unreadable request body"));
        return;
    }
    let body: SyncPostRequest = match serde_json::from_str(&body_str) {
        Ok(b) => b,
        Err(_) => {
            let _ = req.respond(err_response(400, "Invalid JSON body"));
            return;
        }
    };
    let device_id = body.device_id.trim().to_string();
    if device_id.is_empty() || device_id.len() > 64 {
        let _ = req.respond(err_response(400, "Invalid device_id"));
        return;
    }
    if body.deltas.len() > MAX_DELTAS_PER_BATCH {
        let _ = req.respond(err_response(413, "Too many deltas in one request"));
        return;
    }
    for d in &body.deltas {
        if d.client_id.is_empty() || d.client_id.len() > 80 || d.cipher_b64.len() > MAX_DELTA_CHARS {
            let _ = req.respond(err_response(400, "Invalid delta payload"));
            return;
        }
    }
    if let Some(s) = body.snapshot.as_ref() {
        if s.cipher_b64.len() > MAX_SNAPSHOT_CHARS {
            let _ = req.respond(err_response(413, "Snapshot exceeds limit"));
            return;
        }
    }

    let now = now_ms();
    let since = body.since.max(0);
    let mut conn = state.db.lock().unwrap();
    let tx = match conn.transaction() {
        Ok(t) => t,
        Err(_) => {
            let _ = req.respond(err_response(500, "Database transaction error"));
            return;
        }
    };

    let _ = tx.execute(
        "INSERT OR IGNORE INTO vaults (vault_id, auth_hash, head_seq, created_ms, updated_ms) VALUES (?1, ?2, 0, ?3, ?3)",
        params![vault_id, auth_hash, now],
    );
    let vault: Option<(String, i64)> = tx
        .query_row(
            "SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1",
            params![vault_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((stored_hash, mut head_seq)) = vault else {
        let _ = req.respond(err_response(500, "Vault lookup error"));
        return;
    };
    if !timing_safe_eq(&stored_hash, &auth_hash) {
        let _ = req.respond(err_response(401, "Wrong sync passphrase for this vault"));
        return;
    }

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
            let _ = req.respond(err_response(500, "Database write error"));
            return;
        }
    }

    if let Some(snap) = body.snapshot {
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
            let _ = req.respond(err_response(500, "Snapshot write error"));
            return;
        }
    }

    if wrote {
        let _ = tx.execute(
            "UPDATE vaults SET head_seq = ?1, updated_ms = ?2 WHERE vault_id = ?3",
            params![head_seq, now, vault_id],
        );
    }

    if tx.commit().is_err() {
        let _ = req.respond(err_response(500, "Commit failed"));
        return;
    }

    match load_snapshot_and_deltas(&conn, &vault_id, since, Some(&device_id)) {
        Ok((snapshot, deltas)) => {
            let _ = req.respond(json_response(
                200,
                &SyncPostResponse { head_seq, acked, snapshot, deltas },
            ));
        }
        Err(_) => {
            let _ = req.respond(err_response(500, "Database read error"));
        }
    }
}

pub fn serve_state(bind: &str, state: AppState) -> Result<(), String> {
    let server = Server::http(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    eprintln!("holo-sync listening on http://{bind}");
    for req in server.incoming_requests() {
        let st = state.clone();
        std::thread::spawn(move || handle_request(req, &st));
    }
    Ok(())
}

fn main() {
    let bind = std::env::var("SYNC_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_string());
    let db_path: PathBuf = std::env::var("SYNC_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data/holo-sync.db"));
    let access_key = std::env::var("SYNC_ACCESS_KEY").ok().filter(|s| !s.is_empty());

    let conn = open_db(&db_path).expect("failed to open sync sqlite db");
    let state = AppState { db: Arc::new(Mutex::new(conn)), access_key };
    if let Err(e) = serve_state(&bind, state) {
        eprintln!("holo-sync error: {e}");
        std::process::exit(1);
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
        let state = AppState { db: Arc::new(Mutex::new(conn)), access_key: None };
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
        assert_eq!(j1.head_seq, 1);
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
        assert_eq!(j2.head_seq, 2);
        assert_eq!(j2.snapshot.unwrap().cipher_b64, "SNAP1");

        // 3. New device C restores with GET ?since=0
        let r3 = tiny_http_get(&format!("http://{addr}/v1/sync?since=0"), &vault, auth);
        assert_eq!(r3.0, 200);
        let j3: SyncGetResponse = serde_json::from_str(&r3.1).unwrap();
        assert_eq!(j3.head_seq, 2);
        assert_eq!(j3.snapshot.unwrap().cipher_b64, "SNAP1");
        assert_eq!(j3.deltas.len(), 1);
        assert_eq!(j3.deltas[0].seq, 2);

        // 4. Wrong token fails with 401
        let bad = tiny_http_get(&format!("http://{addr}/v1/sync?since=0"), &vault, "Bearer wrong-token-00000000");
        assert_eq!(bad.0, 401);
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
}
