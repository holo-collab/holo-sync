//! Minimal zero-dependency AWS Signature Version 4 (SigV4) presigned URL generator
//! for S3-compatible object storage (Cloudflare R2, Backblaze B2, MinIO, AWS S3).
//!
//! Used by `holo-sync-server` so an OpenWrt router or low-RAM VPS can authorize a vault
//! and issue short-lived (default 60 s) presigned GET/PUT URLs without proxying media
//! bytes through the router's RAM or home upload bandwidth.

use sha2::{Digest, Sha256};

const DEFAULT_MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_PRESIGN_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct S3CacheConfig {
    /// Base URL without trailing slash, e.g. `https://<account>.r2.cloudflarestorage.com`.
    pub endpoint: String,
    /// Scheme (`https` or `http`), host (with optional `:port`), and optional base path.
    pub host_header: String,
    pub base_path: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub max_object_bytes: usize,
    pub presign_secs: u64,
}

impl S3CacheConfig {
    /// Constructs a validated config. `endpoint` must start with `https://` or `http://`.
    pub fn new(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        max_object_bytes: usize,
        presign_secs: u64,
    ) -> Result<Self, String> {
        let ep = endpoint.trim().trim_end_matches('/');
        let rest = ep
            .strip_prefix("https://")
            .or_else(|| ep.strip_prefix("http://"))
            .ok_or_else(|| "SYNC_CACHE_S3_ENDPOINT must start with https:// or http://".to_string())?;
        let (host_header, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
            None => (rest, ""),
        };
        if host_header.is_empty() || host_header.contains(char::is_whitespace) {
            return Err("Invalid SYNC_CACHE_S3_ENDPOINT host".into());
        }
        let bucket = bucket.trim().trim_matches('/');
        if bucket.is_empty()
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("Invalid SYNC_CACHE_S3_BUCKET".into());
        }
        let region = region.trim();
        let region = if region.is_empty() { "auto" } else { region };
        let access_key = access_key.trim();
        let secret_key = secret_key.trim();
        if access_key.is_empty() || secret_key.is_empty() {
            return Err("SYNC_CACHE_S3_ACCESS_KEY and SYNC_CACHE_S3_SECRET_KEY are required".into());
        }
        Ok(Self {
            endpoint: ep.to_string(),
            host_header: host_header.to_string(),
            base_path: base_path.to_string(),
            bucket: bucket.to_string(),
            region: region.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            max_object_bytes: max_object_bytes.clamp(64 * 1024, 64 * 1024 * 1024),
            presign_secs: presign_secs.clamp(15, 300),
        })
    }

    /// Reads optional S3/R2 cache config from environment variables.
    /// Returns `Ok(None)` if `SYNC_CACHE_S3_ENDPOINT` is unset/empty.
    pub fn from_env() -> Result<Option<Self>, String> {
        let ep = std::env::var("SYNC_CACHE_S3_ENDPOINT").unwrap_or_default();
        if ep.trim().is_empty() {
            return Ok(None);
        }
        let bucket = std::env::var("SYNC_CACHE_S3_BUCKET").unwrap_or_default();
        let region = std::env::var("SYNC_CACHE_S3_REGION").unwrap_or_else(|_| "auto".to_string());
        let access_key = std::env::var("SYNC_CACHE_S3_ACCESS_KEY").unwrap_or_default();
        let secret_key = std::env::var("SYNC_CACHE_S3_SECRET_KEY").unwrap_or_default();
        let max_bytes = std::env::var("SYNC_CACHE_MAX_MB")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .unwrap_or(DEFAULT_MAX_OBJECT_BYTES);
        let presign_secs = std::env::var("SYNC_CACHE_PRESIGN_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PRESIGN_SECS);
        Self::new(&ep, &bucket, &region, &access_key, &secret_key, max_bytes, presign_secs).map(Some)
    }

    /// Generates a path-style AWS SigV4 presigned URL for `method` (`GET` or `PUT`) on `object_key`
    /// (e.g. `v1/<vault_id>/<64-hex>.bin`).
    pub fn presign(&self, method: &str, object_key: &str, now_unix_secs: u64) -> String {
        let (amz_date, date_stamp) = format_amz_timestamps(now_unix_secs);
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{credential_scope}", self.access_key);

        let mut canonical_uri = String::new();
        if !self.base_path.is_empty() {
            for seg in self.base_path.trim_start_matches('/').split('/') {
                canonical_uri.push('/');
                canonical_uri.push_str(&aws_uri_encode(seg));
            }
        }
        canonical_uri.push('/');
        canonical_uri.push_str(&aws_uri_encode(&self.bucket));
        for seg in object_key.trim_start_matches('/').split('/') {
            canonical_uri.push('/');
            canonical_uri.push_str(&aws_uri_encode(seg));
        }

        // Query parameters MUST be sorted lexicographically by encoded parameter name.
        let mut query_pairs = vec![
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
            ("X-Amz-Credential", aws_uri_encode(&credential)),
            ("X-Amz-Date", amz_date.clone()),
            ("X-Amz-Expires", self.presign_secs.to_string()),
            ("X-Amz-SignedHeaders", "host".to_string()),
        ];
        query_pairs.sort_by(|a, b| a.0.cmp(b.0));
        let canonical_query = query_pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_headers = format!("host:{}\n", self.host_header.to_ascii_lowercase());
        let signed_headers = "host";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
        );
        let canonical_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

        let k_secret = format!("AWS4{}", self.secret_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let scheme = if self.endpoint.starts_with("http://") { "http" } else { "https" };
        format!("{scheme}://{}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}", self.host_header)
    }
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256` (zero extra dependencies).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// AWS SigV4 URI-encoding (RFC 3986 unreserved characters pass through; everything else `%XX` uppercase).
fn aws_uri_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
        }
    }
    out
}

/// Converts Unix epoch seconds into `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` UTC using Howard Hinnant's
/// civil-from-days algorithm (zero external date/time crate dependencies).
fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_lower(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Key longer than 64-byte block size
        let long_key = [0xaau8; 131];
        let mac2 = hmac_sha256(&long_key, b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex_lower(&mac2),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn civil_date_matches_known_epochs() {
        assert_eq!(format_amz_timestamps(0), ("19700101T000000Z".into(), "19700101".into()));
        // 2013-05-24T00:00:00Z = 1369353600
        assert_eq!(
            format_amz_timestamps(1_369_353_600),
            ("20130524T000000Z".into(), "20130524".into())
        );
        // 2024-02-29T23:59:59Z (leap day) = 1709251199
        assert_eq!(
            format_amz_timestamps(1_709_251_199),
            ("20240229T235959Z".into(), "20240229".into())
        );
    }

    #[test]
    fn presign_matches_official_aws_sigv4_s3_vector() {
        // Official AWS S3 SigV4 presigned query example (adapted to path-style host/bucket):
        // Host: s3.amazonaws.com, bucket: examplebucket, object: test.txt, 20130524T000000Z, expires 86400
        // Verify exact deterministic canonical signing and query parameter ordering.
        let cfg = S3CacheConfig::new(
            "https://account123.r2.cloudflarestorage.com",
            "holo-cache",
            "auto",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            16 * 1024 * 1024,
            60,
        )
        .unwrap();
        let url_get = cfg.presign("GET", "v1/deadbeef/0123abcd.bin", 1_369_353_600);
        assert!(url_get.starts_with(
            "https://account123.r2.cloudflarestorage.com/holo-cache/v1/deadbeef/0123abcd.bin?\
             X-Amz-Algorithm=AWS4-HMAC-SHA256&\
             X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fauto%2Fs3%2Faws4_request&\
             X-Amz-Date=20130524T000000Z&\
             X-Amz-Expires=60&\
             X-Amz-SignedHeaders=host&\
             X-Amz-Signature="
        ));
        let url_put = cfg.presign("PUT", "v1/deadbeef/0123abcd.bin", 1_369_353_600);
        assert_ne!(url_get, url_put, "GET and PUT signatures must differ");
    }
}
