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
    return validCacheKey(key) ? { key, upload: true } : { invalid: true };
  }
  return validCacheKey(rest) ? { key: rest, upload: false } : { invalid: true };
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
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "GET" && (path === "/v1/health" || path === "/")) {
      return json({
        ok: true,
        server: "holo-sync",
        backend: "cloudflare-d1",
        version: 1,
        cloud_cache: Boolean(env.CACHE_BUCKET),
      });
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

      if (!cacheReq.upload && request.method === "GET") {
        const obj = await bucket.get(r2Key);
        if (!obj) {
          return err("Not found", 404);
        }
        return new Response(obj.body, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            "cache-control": "private, max-age=3600",
          },
        });
      }

      if (cacheReq.upload && request.method === "POST") {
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

      if (!cacheReq.upload && request.method === "PUT") {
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
