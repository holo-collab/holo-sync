//! Zero-upload E2EE media cache backends (`none`, `disk`, `s3`/`r2`) for `holo-sync-server`.
//!
//! Stores strictly opaque `HCC2` (`AES-256-GCM`) ciphertext bound to the 64-hex object key.
//! Upstream fetches come from the host (home NAS / residential IP) with strict SSRF protection
//! and image magic-byte validation. Low-RAM mode caps objects at 8 MiB and serializes fetches.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::Serialize;

use crate::s3::S3CacheConfig;

const DEFAULT_MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const LOW_RAM_MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_DISK_CAP_GB: u64 = 10;
const TOUCH_INTERVAL_SECS: u64 = 3600;

#[derive(Clone, Debug, Serialize)]
pub struct CacheCaps {
    pub enabled: bool,
    pub backend: String,
    pub tee_fetch: bool,
    pub hls_enabled: bool,
    pub max_object_bytes: usize,
    pub cap_mb: u64,
    pub hls_cap_mb: u64,
}

impl CacheCaps {
    pub fn none() -> Self {
        Self {
            enabled: false,
            backend: "none".to_string(),
            tee_fetch: false,
            hls_enabled: false,
            max_object_bytes: 0,
            cap_mb: 0,
            hls_cap_mb: 0,
        }
    }
}

#[derive(Clone)]
pub enum CacheBackend {
    None,
    LocalDisk(Arc<DiskCache>),
    S3(Arc<S3CacheConfig>),
}

pub struct DiskCache {
    pub dir: PathBuf,
    pub max_bytes: u64,
    pub max_object_bytes: usize,
    used_bytes: Mutex<u64>,
    evict_lock: Mutex<()>,
}

pub struct CacheService {
    pub backend: CacheBackend,
    fetch_agent: ureq::Agent,
    s3_agent: ureq::Agent,
    low_ram_gate: Option<Mutex<()>>,
}

pub enum CacheFetchResult {
    HitBytes(Vec<u8>),
    HitRedirect(String),
    MissBytes(Vec<u8>),
    NotFound,
    UpstreamFail(String),
    TooLarge,
    BadRequest(String),
    Error(String),
}

impl CacheService {
    pub fn new(backend: CacheBackend, low_ram: bool) -> Self {
        let fetch_agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(5)
            .build()
            .into();
        let s3_agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .build()
            .into();
        Self {
            backend,
            fetch_agent,
            s3_agent,
            low_ram_gate: low_ram.then(|| Mutex::new(())),
        }
    }

    pub fn from_env(low_ram: bool) -> Result<Self, String> {
        let default_obj_mb = if low_ram { LOW_RAM_MAX_OBJECT_BYTES } else { DEFAULT_MAX_OBJECT_BYTES };
        let max_obj_bytes = std::env::var("SYNC_CACHE_MAX_MB")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|mb| mb.saturating_mul(1024 * 1024).clamp(64 * 1024, if low_ram { LOW_RAM_MAX_OBJECT_BYTES } else { 64 * 1024 * 1024 }))
            .unwrap_or(default_obj_mb);

        let mode_raw = std::env::var("SYNC_CACHE_MODE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let disk_dir = std::env::var("SYNC_CACHE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let s3_ep = std::env::var("SYNC_CACHE_S3_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let chosen = if !mode_raw.is_empty() {
            mode_raw
        } else if disk_dir.is_some() {
            "disk".to_string()
        } else if s3_ep.is_some() {
            "s3".to_string()
        } else {
            "none".to_string()
        };

        let backend = match chosen.as_str() {
            "" | "none" | "off" | "disabled" => CacheBackend::None,
            "disk" | "local" => {
                let dir = PathBuf::from(disk_dir.unwrap_or_else(|| "./data/cache".to_string()));
                let cap_gb = std::env::var("SYNC_CACHE_MAX_GB")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|&g| g > 0)
                    .unwrap_or(DEFAULT_DISK_CAP_GB);
                let max_bytes = cap_gb.saturating_mul(1024 * 1024 * 1024);
                CacheBackend::LocalDisk(Arc::new(DiskCache::open(dir, max_bytes, max_obj_bytes)?))
            }
            "s3" | "r2" => {
                let mut cfg = S3CacheConfig::from_env()?
                    .ok_or_else(|| "SYNC_CACHE_MODE=s3 requires SYNC_CACHE_S3_ENDPOINT".to_string())?;
                if low_ram && cfg.max_object_bytes > LOW_RAM_MAX_OBJECT_BYTES {
                    cfg.max_object_bytes = LOW_RAM_MAX_OBJECT_BYTES;
                }
                CacheBackend::S3(Arc::new(cfg))
            }
            other => return Err(format!("Unknown SYNC_CACHE_MODE '{other}' (expected none, disk, or s3)")),
        };
        Ok(Self::new(backend, low_ram))
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self.backend, CacheBackend::None)
    }

    pub fn caps(&self) -> CacheCaps {
        match &self.backend {
            CacheBackend::None => CacheCaps::none(),
            CacheBackend::LocalDisk(d) => CacheCaps {
                enabled: true,
                backend: "disk".to_string(),
                tee_fetch: true,
                hls_enabled: false,
                max_object_bytes: d.max_object_bytes,
                cap_mb: d.max_bytes / (1024 * 1024),
                hls_cap_mb: 0,
            },
            CacheBackend::S3(s3) => {
                let kind = if s3.endpoint.to_ascii_lowercase().contains("r2.cloudflarestorage.com") {
                    "r2"
                } else {
                    "s3"
                };
                CacheCaps {
                    enabled: true,
                    backend: kind.to_string(),
                    tee_fetch: true,
                    hls_enabled: false,
                    max_object_bytes: s3.max_object_bytes,
                    cap_mb: 0,
                    hls_cap_mb: 0,
                }
            }
        }
    }

    pub fn get_object(&self, vault_id: &str, key: &str, now_secs: u64) -> CacheFetchResult {
        match &self.backend {
            CacheBackend::None => CacheFetchResult::Error("Cloud cache is not configured on this server".into()),
            CacheBackend::LocalDisk(disk) => match disk.get(vault_id, key) {
                Some(bytes) => CacheFetchResult::HitBytes(bytes),
                None => CacheFetchResult::NotFound,
            },
            CacheBackend::S3(s3) => {
                let obj_key = format!("v1/{vault_id}/{key}.bin");
                CacheFetchResult::HitRedirect(s3.presign("GET", &obj_key, now_secs))
            }
        }
    }

    pub fn tee_fetch(
        &self,
        vault_id: &str,
        key: &str,
        raw_cache_key_hex: &str,
        target_url: &str,
        headers: &[(String, String)],
        now_secs: u64,
    ) -> CacheFetchResult {
        let _low_ram_guard = self.low_ram_gate.as_ref().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        let max_obj = match &self.backend {
            CacheBackend::None => return CacheFetchResult::Error("Cloud cache is not configured on this server".into()),
            CacheBackend::LocalDisk(d) => d.max_object_bytes,
            CacheBackend::S3(s) => s.max_object_bytes,
        };

        let Some(enc_key) = parse_hex32(raw_cache_key_hex) else {
            return CacheFetchResult::BadRequest("Missing or invalid X-Holo-Cache-Key header".into());
        };
        if !is_safe_upstream_url(target_url) {
            return CacheFetchResult::BadRequest("Invalid or disallowed upstream URL".into());
        }

        // 1. Check backend cache first.
        match &self.backend {
            CacheBackend::None => unreachable!(),
            CacheBackend::LocalDisk(disk) => {
                if let Some(hit) = disk.get(vault_id, key) {
                    return CacheFetchResult::HitBytes(hit);
                }
            }
            CacheBackend::S3(s3) => {
                let obj_key = format!("v1/{vault_id}/{key}.bin");
                let get_url = s3.presign("GET", &obj_key, now_secs);
                if let Ok(mut resp) = self.s3_agent.get(&get_url).call() {
                    if resp.status().as_u16() == 200 {
                        if let Some(hit) = read_bounded(resp.body_mut(), max_obj + 64) {
                            return CacheFetchResult::HitBytes(hit);
                        }
                    }
                }
            }
        }

        // 2. Cache MISS — fetch upstream server-side (never leaks vault/auth headers!).
        let mut req = self.fetch_agent.get(target_url);
        let mut has_ua = false;
        for (name, val) in headers {
            let low = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if v.is_empty() || v.len() > 4096 || !is_allowed_upstream_header(&low) {
                continue;
            }
            if low == "user-agent" {
                has_ua = true;
            }
            req = req.header(low.as_str(), v);
        }
        if !has_ua {
            req = req.header(
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            );
        }
        let mut upstream = match req.call() {
            Ok(r) => r,
            Err(_) => return CacheFetchResult::UpstreamFail("Upstream fetch failed".into()),
        };
        let status = upstream.status().as_u16();
        if !(200..300).contains(&status) {
            return CacheFetchResult::UpstreamFail(format!("Upstream HTTP {status}"));
        }
        let ctype = upstream
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ctype.contains("text/html") || ctype.contains("application/xhtml") {
            return CacheFetchResult::UpstreamFail("Upstream returned HTML challenge".into());
        }
        if let Some(cl) = upstream
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if cl > max_obj {
                return CacheFetchResult::TooLarge;
            }
        }
        let Some(plain) = read_bounded(upstream.body_mut(), max_obj) else {
            return CacheFetchResult::UpstreamFail("Upstream image unreadable or exceeds limit".into());
        };
        if !looks_like_image(&plain) {
            return CacheFetchResult::UpstreamFail("Upstream body is not a valid image".into());
        }

        // 3. Encrypt HCC2 AES-256-GCM in RAM, store to backend, and return encrypted blob.
        let encrypted = match seal_hcc2(&enc_key, key, &plain) {
            Ok(e) => e,
            Err(e) => return CacheFetchResult::Error(e),
        };
        drop(plain);
        match &self.backend {
            CacheBackend::None => unreachable!(),
            CacheBackend::LocalDisk(disk) => {
                let _ = disk.put(vault_id, key, &encrypted);
            }
            CacheBackend::S3(s3) => {
                let obj_key = format!("v1/{vault_id}/{key}.bin");
                let put_url = s3.presign("PUT", &obj_key, now_secs);
                let _ = self
                    .s3_agent
                    .put(&put_url)
                    .header("Content-Type", "application/octet-stream")
                    .send(&encrypted[..]);
            }
        }
        CacheFetchResult::MissBytes(encrypted)
    }

    /// Runs a real write + read + delete self-test against the configured backend (used by `--check`).
    pub fn probe(&self, now_secs: u64) -> Result<String, String> {
        match &self.backend {
            CacheBackend::None => Ok("Disabled (sync only)".to_string()),
            CacheBackend::LocalDisk(disk) => {
                fs::create_dir_all(&disk.dir).map_err(|e| format!("create cache dir: {e}"))?;
                let probe_path = disk.dir.join(".holo_probe.tmp");
                let data = b"holo-cache-probe";
                fs::write(&probe_path, data).map_err(|e| format!("write probe: {e}"))?;
                let got = fs::read(&probe_path).map_err(|e| format!("read probe: {e}"))?;
                let _ = fs::remove_file(&probe_path);
                if got != data {
                    return Err("disk probe readback mismatch".into());
                }
                let used_mb = *disk.used_bytes.lock().unwrap_or_else(|e| e.into_inner()) / (1024 * 1024);
                let cap_mb = disk.max_bytes / (1024 * 1024);
                Ok(format!(
                    "Local disk ready ({}, {used_mb}/{cap_mb} MB used)",
                    disk.dir.display()
                ))
            }
            CacheBackend::S3(s3) => {
                let obj_key = format!("v1/_probe/check-{now_secs}.bin");
                let payload = b"holo-s3-probe-ok";
                let put_url = s3.presign("PUT", &obj_key, now_secs);
                let put_resp = self
                    .s3_agent
                    .put(&put_url)
                    .header("Content-Type", "application/octet-stream")
                    .send(&payload[..])
                    .map_err(|e| format!("S3 PUT failed: {e}"))?;
                let ps = put_resp.status().as_u16();
                if !(200..300).contains(&ps) {
                    return Err(format!("S3 PUT returned HTTP {ps}"));
                }

                let get_url = s3.presign("GET", &obj_key, now_secs);
                let mut get_resp = self
                    .s3_agent
                    .get(&get_url)
                    .call()
                    .map_err(|e| format!("S3 GET failed: {e}"))?;
                let gs = get_resp.status().as_u16();
                let got = if (200..300).contains(&gs) {
                    read_bounded(get_resp.body_mut(), 1024).unwrap_or_default()
                } else {
                    Vec::new()
                };

                let del_url = s3.presign("DELETE", &obj_key, now_secs);
                let _ = self.s3_agent.delete(&del_url).call();

                if !(200..300).contains(&gs) || got != payload {
                    return Err(format!("S3 GET verification failed (HTTP {gs})"));
                }
                Ok(format!("S3/R2 bucket '{}' verified (PUT/GET/DELETE OK)", s3.bucket))
            }
        }
    }
}

impl DiskCache {
    pub fn open(dir: PathBuf, max_bytes: u64, max_object_bytes: usize) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("create cache dir {}: {e}", dir.display()))?;
        let used = dir_bytes(&dir);
        Ok(Self {
            dir,
            max_bytes,
            max_object_bytes,
            used_bytes: Mutex::new(used),
            evict_lock: Mutex::new(()),
        })
    }

    fn obj_path(&self, vault_id: &str, key: &str) -> PathBuf {
        self.dir.join("v1").join(vault_id).join(format!("{key}.bin"))
    }

    pub fn get(&self, vault_id: &str, key: &str) -> Option<Vec<u8>> {
        let p = self.obj_path(vault_id, key);
        let meta = fs::metadata(&p).ok()?;
        let data = fs::read(&p).ok()?;
        if data.is_empty() {
            return None;
        }
        // Refresh mtime lazily (at most once/hour) to avoid flash/SSD write amplification.
        if let Ok(mtime) = meta.modified() {
            if mtime.elapsed().unwrap_or_default().as_secs() >= TOUCH_INTERVAL_SECS {
                if let Ok(f) = fs::OpenOptions::new().write(true).open(&p) {
                    let _ = f.set_modified(SystemTime::now());
                }
            }
        }
        Some(data)
    }

    pub fn put(&self, vault_id: &str, key: &str, blob: &[u8]) -> Result<(), String> {
        let p = self.obj_path(vault_id, key);
        let Some(parent) = p.parent() else {
            return Err("invalid cache object path".into());
        };
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let old_len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        let tmp = parent.join(format!("{key}.tmp"));
        fs::write(&tmp, blob).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
        let new_len = blob.len() as u64;
        let cur_used = {
            let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
            if new_len >= old_len {
                *used = used.saturating_add(new_len - old_len);
            } else {
                *used = used.saturating_sub(old_len - new_len);
            }
            *used
        };
        if self.max_bytes > 0 && cur_used > self.max_bytes {
            self.evict_lru();
        }
        Ok(())
    }

    fn evict_lru(&self) {
        let Ok(_g) = self.evict_lock.try_lock() else {
            return;
        };
        let target = (self.max_bytes / 10).saturating_mul(9);
        let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        collect_bin_files(&self.dir, &mut files);
        let mut total: u64 = files.iter().map(|(_, sz, _)| *sz).sum();
        if total <= self.max_bytes {
            *self.used_bytes.lock().unwrap_or_else(|e| e.into_inner()) = total;
            return;
        }
        files.sort_by_key(|(_, _, mt)| *mt);
        for (path, sz, _) in files {
            if total <= target {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(sz);
            }
        }
        *self.used_bytes.lock().unwrap_or_else(|e| e.into_inner()) = total;
    }
}

fn dir_bytes(root: &Path) -> u64 {
    let mut files = Vec::new();
    collect_bin_files(root, &mut files);
    files.iter().map(|(_, sz, _)| *sz).sum()
}

fn collect_bin_files(dir: &Path, out: &mut Vec<(PathBuf, u64, SystemTime)>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_bin_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("bin") {
            if let Ok(meta) = entry.metadata() {
                let mt = meta.modified().unwrap_or(UNIX_EPOCH);
                out.push((p, meta.len(), mt));
            }
        }
    }
}

fn seal_hcc2(raw_key: &[u8; 32], object_key: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(raw_key).map_err(|_| "aes key init".to_string())?;
    let mut iv = [0u8; 12];
    getrandom::getrandom(&mut iv).map_err(|e| format!("rng: {e}"))?;
    let aad = format!("HOLO-CACHE-V2:{object_key}");
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: aad.as_bytes() })
        .map_err(|_| "cache encrypt failed".to_string())?;
    let mut out = Vec::with_capacity(4 + 12 + ct.len());
    out.extend_from_slice(b"HCC2");
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn parse_hex32(hex: &str) -> Option<[u8; 32]> {
    let t = hex.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn is_allowed_upstream_header(name_low: &str) -> bool {
    matches!(
        name_low,
        "referer"
            | "user-agent"
            | "cookie"
            | "accept"
            | "accept-language"
            | "origin"
            | "sec-fetch-dest"
            | "sec-fetch-mode"
            | "sec-fetch-site"
    )
}

pub fn is_safe_upstream_url(raw_url: &str) -> bool {
    let t = raw_url.trim();
    if t.is_empty() || t.len() > 4096 {
        return false;
    }
    let Some(rest) = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.split('@').next_back().unwrap_or("");
    let host = if let Some(s) = host_port.strip_prefix('[') {
        s.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".localhost")
    {
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 0
                    || o[0] == 10
                    || o[0] == 127
                    || (o[0] == 169 && o[1] == 254)
                    || (o[0] == 172 && (16..=31).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 168)
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                {
                    return false;
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() || v6.to_ipv4_mapped().is_some() {
                    return false;
                }
                let seg0 = v6.segments()[0];
                if (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00 {
                    return false;
                }
            }
        }
    }
    true
}

fn looks_like_image(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    if bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff {
        return true; // JPEG
    }
    if bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4e && bytes[3] == 0x47 {
        return true; // PNG
    }
    if bytes[0] == 0x47 && bytes[1] == 0x49 && bytes[2] == 0x46 && bytes[3] == 0x38 {
        return true; // GIF
    }
    if bytes[0] == 0x52
        && bytes[1] == 0x49
        && bytes[2] == 0x46
        && bytes[3] == 0x46
        && bytes[8] == 0x57
        && bytes[9] == 0x45
        && bytes[10] == 0x42
        && bytes[11] == 0x50
    {
        return true; // WEBP
    }
    if bytes[0] == 0x42 && bytes[1] == 0x4d {
        return true; // BMP
    }
    if bytes[4] == 0x66 && bytes[5] == 0x74 && bytes[6] == 0x79 && bytes[7] == 0x70 {
        return true; // AVIF / HEIC / HEIF
    }
    false
}

fn read_bounded(body: &mut ureq::Body, max_bytes: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    body.as_reader()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_cache_hcc2_roundtrip_and_lru_eviction() {
        let dir = std::env::temp_dir().join(format!("holo-sync-disk-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let disk = DiskCache::open(dir.clone(), 400, 1024).unwrap();
        let key = [0x42u8; 32];
        let k1 = "1".repeat(64);
        let k2 = "2".repeat(64);
        let k3 = "3".repeat(64);
        let enc1 = seal_hcc2(&key, &k1, &vec![0xaau8; 160]).unwrap();
        let enc2 = seal_hcc2(&key, &k2, &vec![0xbbu8; 160]).unwrap();
        let enc3 = seal_hcc2(&key, &k3, &vec![0xccu8; 160]).unwrap();
        disk.put("vault1", &k1, &enc1).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        disk.put("vault1", &k2, &enc2).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        disk.put("vault1", &k3, &enc3).unwrap();
        // Cap is 400 B; 3 * ~192 B > 400 -> oldest (k1) evicted!
        assert!(disk.get("vault1", &k1).is_none());
        assert!(disk.get("vault1", &k3).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssrf_blocks_private_and_loopback() {
        assert!(!is_safe_upstream_url("http://127.0.0.1/secret"));
        assert!(!is_safe_upstream_url("http://192.168.1.1/admin"));
        assert!(!is_safe_upstream_url("http://100.64.0.1/ts"));
        assert!(!is_safe_upstream_url("http://localhost:8080/x"));
        assert!(is_safe_upstream_url("https://cdn.example.com/page1.jpg"));
    }
}
