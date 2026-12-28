/**
 * holo-sync v1 — Zero-knowledge E2EE sync Worker for Cloudflare Workers + D1.
 *
 * The server never sees plaintext manga, chapters, history, or keys; every
 * snapshot and delta is opaque base64 ciphertext encrypted client-side.
 */

const MAX_BODY_BYTES = 8 * 1024 * 1024;
const MAX_CACHE_OBJECT_BYTES = 16 * 1024 * 1024;
const MAX_SNAPSHOT_CHARS = 4_000_000;
const MAX_DELTA_CHARS = 512_000;
const MAX_DELTAS_PER_BATCH = 200;
const AUTH_FAIL_WINDOW_MS = 60_000;
const AUTH_FAIL_LIMIT = 10;

const authFailures = new Map();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function err(message, status = 400) {
  return json({ error: message }, status);
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function validVaultId(id) {
  return typeof id === "string" && /^[a-f0-9]{16,64}$/i.test(id);
}

function validCacheKey(key) {
  return typeof key === "string" && /^[a-f0-9]{64}$/.test(key);
}

function parseCachePath(path) {
  if (!path.startsWith("/v1/cache/")) return null;
  const rest = path.slice("/v1/cache/".length);
  if (rest.endsWith("/upload")) {
    const key = rest.slice(0, -"/upload".length);
    return validCacheKey(key) ? { key, action: "upload" } : { invalid: true };
  }
  if (rest.endsWith("/fetch")) {
    const key = rest.slice(0, -"/fetch".length);
    return validCacheKey(key) ? { key, action: "fetch" } : { invalid: true };
  }
  return validCacheKey(rest) ? { key: rest, action: "object" } : { invalid: true };
}

function parseHex32(hex) {
  if (typeof hex !== "string" || !/^[a-f0-9]{64}$/i.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isSafeUpstreamUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 4096) return false;
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) {
    return false;
  }
  // Reject IPv4 private/loopback/link-local/CGNAT ranges
  const m4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m4) {
    const [a, b] = [Number(m4[1]), Number(m4[2])];
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
  }
  // Reject IPv6 loopback, link-local, unique-local, and IPv4-mapped addresses
  if (host.includes(":")) {
    if (host === "::1" || host === "::" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd") || host.includes(".")) {
      return false;
    }
  }
  return true;
}

function looksLikeImage(bytes) {
  if (!bytes || bytes.byteLength < 12) return false;
  // JPEG
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return true;
  // PNG
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return true;
  // GIF87a / GIF89a
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) return true;
  // RIFF....WEBP
  if (
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
  ) return true;
  // BMP
  if (bytes[0] === 0x42 && bytes[1] === 0x4d) return true;
  // ISO BMFF (AVIF / HEIC / HEIF): ....ftyp
  if (bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) return true;
  return false;
}

const ALLOWED_UPSTREAM_HEADERS = new Set([
  "referer",
  "user-agent",
  "cookie",
  "accept",
  "accept-language",
  "origin",
  "sec-fetch-dest",
  "sec-fetch-mode",
  "sec-fetch-site",
]);

async function sealHcc2(rawKeyBytes, objectKey, plaintext) {
  const cryptoKey = await crypto.subtle.importKey("raw", rawKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`HOLO-CACHE-V2:${objectKey}`);
  const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, cryptoKey, plaintext);
  const ct = new Uint8Array(ctBuf);
  const out = new Uint8Array(4 + 12 + ct.byteLength);
  out[0] = 0x48; // 'H'
  out[1] = 0x43; // 'C'
  out[2] = 0x43; // 'C'
  out[3] = 0x32; // '2'
  out.set(iv, 4);
  out.set(ct, 16);
  return out;
}

function clientIp(request) {
  return (
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

function isRateLimited(ip, nowMs) {
  const rec = authFailures.get(ip);
  if (!rec) return false;
  if (nowMs - rec.windowStart > AUTH_FAIL_WINDOW_MS) {
    authFailures.delete(ip);
    return false;
  }
  return rec.count >= AUTH_FAIL_LIMIT;
}

function recordAuthFailure(ip, nowMs) {
  if (authFailures.size > 4096) {
    for (const [k, v] of authFailures.entries()) {
      if (nowMs - v.windowStart > AUTH_FAIL_WINDOW_MS) {
        authFailures.delete(k);
      }
    }
  }
  const rec = authFailures.get(ip);
  if (!rec || nowMs - rec.windowStart > AUTH_FAIL_WINDOW_MS) {
    authFailures.set(ip, { count: 1, windowStart: nowMs });
  } else {
    rec.count += 1;
  }
}

function clearAuthFailures(ip) {
  authFailures.delete(ip);
}

function newVaultPolicy(env) {
  const allowRaw = String(env.SYNC_ALLOW_NEW_VAULTS ?? "true").trim().toLowerCase();
  const allowNew = !["0", "false", "no", "off"].includes(allowRaw);
  const maxRaw = Number.parseInt(String(env.SYNC_MAX_VAULTS ?? "0"), 10);
  const maxVaults = Number.isFinite(maxRaw) && maxRaw > 0 ? maxRaw : 0;
  const allowedRaw = String(env.SYNC_ALLOWED_VAULTS || "").trim();
  const allowedSet = allowedRaw
    ? new Set(
        allowedRaw
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      )
    : null;
  return { allowNew, maxVaults, allowedSet };
}

async function authorize(request, env, ip, nowMs) {
  if (isRateLimited(ip, nowMs)) {
    return { error: err("Too many failed auth attempts; try again later", 429) };
  }
  const requiredKey = env.SYNC_ACCESS_KEY;
  if (requiredKey) {
    const provided = request.headers.get("x-holo-access") || "";
    if (!timingSafeEqualStr(provided, requiredKey)) {
      recordAuthFailure(ip, nowMs);
      return { error: err("Invalid server access key", 403) };
    }
  }
  const vaultId = (request.headers.get("x-holo-vault") || "").trim().toLowerCase();
  if (!validVaultId(vaultId)) {
    return { error: err("Missing or invalid X-Holo-Vault header", 400) };
  }
  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (token.length < 16) {
    recordAuthFailure(ip, nowMs);
    return { error: err("Missing Bearer token", 401) };
  }
  const authHash = await sha256Hex(token);
  return { vaultId, authHash };
}

async function loadSnapshotAndDeltas(db, vaultId, sinceSeq, deviceIdFilter = null) {
  const snap = await db
    .prepare("SELECT seq, created_ms, cipher_b64 FROM snapshots WHERE vault_id = ?1")
    .bind(vaultId)
    .first();

  let sendSnapshot = null;
  let deltaAfter = sinceSeq;

  if (snap && (sinceSeq === 0 || Number(snap.seq) > sinceSeq)) {
    sendSnapshot = {
      seq: Number(snap.seq),
      created_ms: Number(snap.created_ms),
      cipher_b64: snap.cipher_b64,
    };
    deltaAfter = Math.max(deltaAfter, Number(snap.seq));
  }

  const rows = deviceIdFilter
    ? await db
        .prepare(
          "SELECT seq, device_id, created_ms, cipher_b64 FROM deltas WHERE vault_id = ?1 AND seq > ?2 AND device_id != ?3 ORDER BY seq ASC LIMIT 1000"
        )
        .bind(vaultId, deltaAfter, deviceIdFilter)
        .all()
    : await db
        .prepare(
          "SELECT seq, device_id, created_ms, cipher_b64 FROM deltas WHERE vault_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT 1000"
        )
        .bind(vaultId, deltaAfter)
        .all();

  const deltas = (rows?.results || []).map((r) => ({
    seq: Number(r.seq),
    device_id: r.device_id,
    created_ms: Number(r.created_ms),
    cipher_b64: r.cipher_b64,
  }));

  return { snapshot: sendSnapshot, deltas };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "GET" && (path === "/v1/health" || path === "/")) {
      const cacheOn = Boolean(env.CACHE_BUCKET);
      return json({
        ok: true,
        server: "holo-sync",
        backend: "cloudflare-d1",
        version: 1,
        access_key_required: Boolean(env.SYNC_ACCESS_KEY),
        cloud_cache: cacheOn,
        cache: {
          enabled: cacheOn,
          backend: cacheOn ? "r2" : "none",
          tee_fetch: cacheOn,
          hls_enabled: false,
          max_object_bytes: MAX_CACHE_OBJECT_BYTES,
          cap_mb: 0,
          hls_cap_mb: 0,
        },
        episodes_remote: false,
      });
    }

    if (request.method === "GET" && path === "/v1/verify") {
      const nowMs = Date.now();
      const ip = clientIp(request);
      if (isRateLimited(ip, nowMs)) {
        return err("Too many failed auth attempts; try again later", 429);
      }
      const requiredKey = env.SYNC_ACCESS_KEY;
      const accessReq = Boolean(requiredKey);
      if (requiredKey) {
        const provided = request.headers.get("x-holo-access") || "";
        if (!timingSafeEqualStr(provided, requiredKey)) {
          recordAuthFailure(ip, nowMs);
          return json(
            {
              ok: false,
              server: "holo-sync",
              backend: "cloudflare-d1",
              version: 1,
              access_key_required: true,
              access_key_ok: false,
              vault_status: "access_key_invalid",
              error: "Invalid server access key",
            },
            403
          );
        }
      }
      const cacheOn = Boolean(env.CACHE_BUCKET);
      const cacheCaps = {
        enabled: cacheOn,
        backend: cacheOn ? "r2" : "none",
        tee_fetch: cacheOn,
        hls_enabled: false,
        max_object_bytes: MAX_CACHE_OBJECT_BYTES,
        cap_mb: 0,
        hls_cap_mb: 0,
      };
      const vaultId = (request.headers.get("x-holo-vault") || "").trim().toLowerCase();
      const authHdr = request.headers.get("authorization") || "";
      const token = authHdr.startsWith("Bearer ") ? authHdr.slice(7).trim() : "";
      if (!vaultId || !token) {
        return json({
          ok: true,
          server: "holo-sync",
          backend: "cloudflare-d1",
          version: 1,
          access_key_required: accessReq,
          access_key_ok: true,
          vault_status: "missing_passphrase",
          head_seq: 0,
          cache: cacheCaps,
          cache_status: cacheOn ? "ready" : "disabled",
          cache_error: "",
          episodes_remote: false,
        });
      }
      if (!validVaultId(vaultId) || token.length < 16) {
        recordAuthFailure(ip, nowMs);
        return err("Invalid vault credentials", 400);
      }
      const authHash = await sha256Hex(token);
      const vault = await env.DB
        .prepare("SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1")
        .bind(vaultId)
        .first();
      let ok = true;
      let status = 200;
      let vaultStatus = "new_vault";
      let headSeq = 0;
      if (vault) {
        if (timingSafeEqualStr(vault.auth_hash, authHash)) {
          clearAuthFailures(ip);
          vaultStatus = "ready";
          headSeq = Number(vault.head_seq);
        } else {
          recordAuthFailure(ip, nowMs);
          ok = false;
          status = 401;
          vaultStatus = "wrong_passphrase";
        }
      } else {
        const policy = newVaultPolicy(env);
        const allowed = !policy.allowedSet || policy.allowedSet.has(vaultId);
        let underMax = true;
        if (policy.maxVaults > 0) {
          const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM vaults").first();
          underMax = Number(countRow?.n || 0) < policy.maxVaults;
        }
        if (!policy.allowNew || !allowed || !underMax) {
          ok = false;
          vaultStatus = "new_vault_disabled";
        }
      }
      return json(
        {
          ok,
          server: "holo-sync",
          backend: "cloudflare-d1",
          version: 1,
          access_key_required: accessReq,
          access_key_ok: true,
          vault_status: vaultStatus,
          head_seq: headSeq,
          cache: cacheCaps,
          cache_status: cacheOn ? "ready" : "disabled",
          cache_error: "",
          episodes_remote: false,
        },
        status
      );
    }

    const cacheReq = parseCachePath(path);
    if (cacheReq) {
      if (cacheReq.invalid) {
        return err("Invalid cache key", 400);
      }
      const nowMs = Date.now();
      const ip = clientIp(request);
      const auth = await authorize(request, env, ip, nowMs);
      if (auth.error) return auth.error;
      const { vaultId, authHash } = auth;
      const vault = await env.DB
        .prepare("SELECT auth_hash FROM vaults WHERE vault_id = ?1")
        .bind(vaultId)
        .first();
      if (!vault || !timingSafeEqualStr(vault.auth_hash, authHash)) {
        recordAuthFailure(ip, nowMs);
        return err("Wrong sync passphrase for this vault", 401);
      }
      clearAuthFailures(ip);

      const bucket = env.CACHE_BUCKET;
      if (!bucket) {
        return err("Cloud cache is not configured on this server", 501);
      }
      const r2Key = `v1/${vaultId}/${cacheReq.key}.bin`;

      if (cacheReq.action === "object" && request.method === "GET") {
        const obj = await bucket.get(r2Key);
        if (!obj) {
          return err("Not found", 404);
        }
        return new Response(obj.body, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "x-holo-cache": "HIT",
            "cache-control": "private, max-age=3600",
          },
        });
      }

      if (cacheReq.action === "fetch" && request.method === "POST") {
        // 1. Check R2 cache first — single roundtrip HIT!
        const cached = await bucket.get(r2Key);
        if (cached) {
          return new Response(cached.body, {
            status: 200,
            headers: {
              "content-type": "application/octet-stream",
              "x-holo-cache": "HIT",
              "cache-control": "private, max-age=3600",
            },
          });
        }

        // 2. Cache MISS — validate key + upstream URL, fetch upstream, encrypt HCC2 in RAM,
        //    save to R2 in background via ctx.waitUntil, and return encrypted blob to client.
        const rawCacheKey = parseHex32((request.headers.get("x-holo-cache-key") || "").trim());
        if (!rawCacheKey) {
          return err("Missing or invalid X-Holo-Cache-Key header", 400);
        }
        let body;
        try {
          body = await request.json();
        } catch {
          return err("Invalid JSON body", 400);
        }
        if (!isSafeUpstreamUrl(body?.url)) {
          return err("Invalid or disallowed upstream URL", 400);
        }

        const fwdHeaders = new Headers();
        if (Array.isArray(body.headers)) {
          for (const pair of body.headers) {
            if (!Array.isArray(pair) || pair.length < 2) continue;
            const name = String(pair[0] || "").trim().toLowerCase();
            const val = String(pair[1] || "").trim();
            if (ALLOWED_UPSTREAM_HEADERS.has(name) && val.length > 0 && val.length <= 4096) {
              fwdHeaders.set(name, val);
            }
          }
        }
        if (!fwdHeaders.has("user-agent")) {
          fwdHeaders.set(
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
          );
        }

        let upstream;
        try {
          upstream = await fetch(body.url, { method: "GET", headers: fwdHeaders, redirect: "follow" });
        } catch {
          return new Response(JSON.stringify({ error: "Upstream fetch failed" }), {
            status: 502,
            headers: { "content-type": "application/json", "x-holo-cache": "UPSTREAM-FAIL", "cache-control": "no-store" },
          });
        }
        if (!upstream.ok) {
          return new Response(JSON.stringify({ error: `Upstream HTTP ${upstream.status}` }), {
            status: 502,
            headers: { "content-type": "application/json", "x-holo-cache": "UPSTREAM-FAIL", "cache-control": "no-store" },
          });
        }
        const ct = (upstream.headers.get("content-type") || "").toLowerCase();
        if (ct.includes("text/html") || ct.includes("application/xhtml")) {
          return new Response(JSON.stringify({ error: "Upstream returned HTML challenge" }), {
            status: 502,
            headers: { "content-type": "application/json", "x-holo-cache": "UPSTREAM-FAIL", "cache-control": "no-store" },
          });
        }
        const cl = Number.parseInt(upstream.headers.get("content-length") || "0", 10);
        if (Number.isFinite(cl) && cl > MAX_CACHE_OBJECT_BYTES) {
          return err("Upstream image exceeds size limit", 413);
        }
        const plainBuf = await upstream.arrayBuffer();
        const plain = new Uint8Array(plainBuf);
        if (plain.byteLength > MAX_CACHE_OBJECT_BYTES || !looksLikeImage(plain)) {
          return new Response(JSON.stringify({ error: "Upstream body is not a valid image" }), {
            status: 502,
            headers: { "content-type": "application/json", "x-holo-cache": "UPSTREAM-FAIL", "cache-control": "no-store" },
          });
        }

        const encrypted = await sealHcc2(rawCacheKey, cacheReq.key, plain);
        const putPromise = bucket
          .put(r2Key, encrypted, { httpMetadata: { contentType: "application/octet-stream" } })
          .catch(() => {});
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(putPromise);
        } else {
          await putPromise;
        }

        return new Response(encrypted, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "x-holo-cache": "MISS",
            "cache-control": "no-store",
          },
        });
      }

      if (cacheReq.action === "upload" && request.method === "POST") {
        const sizeParam = Number.parseInt(url.searchParams.get("size") || "0", 10);
        if (Number.isFinite(sizeParam) && sizeParam > MAX_CACHE_OBJECT_BYTES) {
          return err("Cache object exceeds size limit", 413);
        }
        return json({
          mode: "direct",
          url: `/v1/cache/${cacheReq.key}`,
          max_bytes: MAX_CACHE_OBJECT_BYTES,
        });
      }

      if (cacheReq.action === "object" && request.method === "PUT") {
        const contentLen = Number.parseInt(request.headers.get("content-length") || "0", 10);
        if (Number.isFinite(contentLen) && contentLen > MAX_CACHE_OBJECT_BYTES) {
          return err("Cache object exceeds size limit", 413);
        }
        const raw = await request.arrayBuffer();
        if (raw.byteLength === 0) {
          return err("Empty cache payload", 400);
        }
        if (raw.byteLength > MAX_CACHE_OBJECT_BYTES) {
          return err("Cache object exceeds size limit", 413);
        }
        await bucket.put(r2Key, raw, {
          httpMetadata: { contentType: "application/octet-stream" },
        });
        return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
      }

      return err("Method not allowed", 405);
    }

    if (path !== "/v1/sync") {
      return err("Not found", 404);
    }

    const nowMs = Date.now();
    const ip = clientIp(request);
    const auth = await authorize(request, env, ip, nowMs);
    if (auth.error) return auth.error;
    const { vaultId, authHash } = auth;
    const db = env.DB;

    if (request.method === "GET") {
      const since = Math.max(0, Number.parseInt(url.searchParams.get("since") || "0", 10) || 0);
      const device = url.searchParams.get("device") || null;
      const vault = await db
        .prepare("SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1")
        .bind(vaultId)
        .first();
      if (!vault) {
        return json({ head_seq: 0, snapshot: null, deltas: [] });
      }
      if (!timingSafeEqualStr(vault.auth_hash, authHash)) {
        recordAuthFailure(ip, nowMs);
        return err("Wrong sync passphrase for this vault", 401);
      }
      clearAuthFailures(ip);
      const { snapshot, deltas } = await loadSnapshotAndDeltas(db, vaultId, since, device);
      return json({
        head_seq: Number(vault.head_seq),
        snapshot,
        deltas,
      });
    }

    if (request.method !== "POST") {
      return err("Method not allowed", 405);
    }

    const contentLen = Number.parseInt(request.headers.get("content-length") || "0", 10);
    if (Number.isFinite(contentLen) && contentLen > MAX_BODY_BYTES) {
      return err("Request body exceeds limit", 413);
    }

    let bodyText;
    try {
      bodyText = await request.text();
    } catch {
      return err("Unreadable request body", 400);
    }
    if (bodyText.length > MAX_BODY_BYTES) {
      return err("Request body exceeds limit", 413);
    }

    let body;
    try {
      body = JSON.parse(bodyText);
    } catch {
      return err("Invalid JSON body", 400);
    }

    const deviceId = typeof body.device_id === "string" ? body.device_id.trim() : "";
    if (!deviceId || deviceId.length > 64) {
      return err("Invalid device_id", 400);
    }
    const since = Math.max(0, Number(body.since) || 0);
    const incomingDeltas = Array.isArray(body.deltas) ? body.deltas : [];
    if (incomingDeltas.length > MAX_DELTAS_PER_BATCH) {
      return err("Too many deltas in one request", 413);
    }
    for (const d of incomingDeltas) {
      if (
        !d ||
        typeof d.client_id !== "string" ||
        !d.client_id ||
        d.client_id.length > 80 ||
        typeof d.cipher_b64 !== "string" ||
        d.cipher_b64.length > MAX_DELTA_CHARS
      ) {
        return err("Invalid delta payload", 400);
      }
    }
    const incomingSnap = body.snapshot || null;
    if (incomingSnap) {
      if (typeof incomingSnap.cipher_b64 !== "string" || incomingSnap.cipher_b64.length > MAX_SNAPSHOT_CHARS) {
        return err("Snapshot exceeds limit", 413);
      }
    }

    let vault = await db
      .prepare("SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1")
      .bind(vaultId)
      .first();

    if (!vault) {
      const policy = newVaultPolicy(env);
      if (policy.allowedSet && !policy.allowedSet.has(vaultId)) {
        return err("Vault not allowed on this server", 403);
      }
      if (!policy.allowNew) {
        return err("New vault creation is disabled on this server", 403);
      }
      if (policy.maxVaults > 0) {
        const countRow = await db.prepare("SELECT COUNT(*) AS n FROM vaults").first();
        if (Number(countRow?.n || 0) >= policy.maxVaults) {
          return err("Maximum vault limit reached on this server", 403);
        }
      }
      await db
        .prepare("INSERT OR IGNORE INTO vaults (vault_id, auth_hash, head_seq, created_ms, updated_ms) VALUES (?1, ?2, 0, ?3, ?3)")
        .bind(vaultId, authHash, nowMs)
        .run();
      vault = await db
        .prepare("SELECT auth_hash, head_seq FROM vaults WHERE vault_id = ?1")
        .bind(vaultId)
        .first();
    }

    if (!vault || !timingSafeEqualStr(vault.auth_hash, authHash)) {
      recordAuthFailure(ip, nowMs);
      return err("Wrong sync passphrase for this vault", 401);
    }
    clearAuthFailures(ip);

    let headSeq = Number(vault.head_seq);
    let acked = 0;
    const stmts = [];

    for (const d of incomingDeltas) {
      const seen = await db
        .prepare("SELECT 1 AS ok FROM deltas WHERE vault_id = ?1 AND device_id = ?2 AND client_id = ?3")
        .bind(vaultId, deviceId, d.client_id)
        .first();
      if (seen) {
        acked += 1;
        continue;
      }
      headSeq += 1;
      acked += 1;
      const created = Number(d.created_ms) || nowMs;
      stmts.push(
        db
          .prepare(
            "INSERT INTO deltas (vault_id, seq, device_id, client_id, created_ms, cipher_b64) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
          )
          .bind(vaultId, headSeq, deviceId, d.client_id, created, d.cipher_b64)
      );
    }

    if (incomingSnap) {
      headSeq += 1;
      const snapCreated = Number(incomingSnap.created_ms) || nowMs;
      stmts.push(
        db
          .prepare(
            "INSERT OR REPLACE INTO snapshots (vault_id, seq, created_ms, cipher_b64) VALUES (?1, ?2, ?3, ?4)"
          )
          .bind(vaultId, headSeq, snapCreated, incomingSnap.cipher_b64)
      );
      stmts.push(
        db.prepare("DELETE FROM deltas WHERE vault_id = ?1 AND seq < ?2").bind(vaultId, headSeq)
      );
    }

    if (stmts.length > 0) {
      stmts.unshift(
        db.prepare("UPDATE vaults SET head_seq = ?1, updated_ms = ?2 WHERE vault_id = ?3").bind(headSeq, nowMs, vaultId)
      );
      await db.batch(stmts);
    }

    const { snapshot, deltas } = await loadSnapshotAndDeltas(db, vaultId, since, deviceId);
    return json({
      head_seq: headSeq,
      acked,
      snapshot,
      deltas,
    });
  },
};
