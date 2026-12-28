import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.js";

/** Minimal faithful mock of Cloudflare D1 for the SQL used in worker.js. */
function makeD1Mock() {
  const vaults = new Map();
  const snapshots = new Map();
  const deltas = [];

  function exec(sql, args, mode) {
    const q = sql.replace(/\s+/g, " ").trim();
    if (q.startsWith("SELECT COUNT(*) AS n FROM vaults")) {
      return { n: vaults.size };
    }
    if (q.startsWith("SELECT auth_hash, head_seq FROM vaults WHERE vault_id") || q.startsWith("SELECT auth_hash FROM vaults WHERE vault_id")) {
      const v = vaults.get(args[0]) || null;
      return mode === "first" ? v : { results: v ? [v] : [] };
    }
    if (q.startsWith("INSERT OR IGNORE INTO vaults")) {
      const [id, auth_hash, now] = args;
      if (!vaults.has(id)) {
        vaults.set(id, { vault_id: id, auth_hash, head_seq: 0, created_ms: now, updated_ms: now });
      }
      return { success: true };
    }
    if (q.startsWith("UPDATE vaults SET head_seq")) {
      const [head_seq, updated_ms, id] = args;
      const v = vaults.get(id);
      if (v) {
        v.head_seq = head_seq;
        v.updated_ms = updated_ms;
      }
      return { success: true };
    }
    if (q.startsWith("SELECT seq, created_ms, cipher_b64 FROM snapshots WHERE vault_id")) {
      const s = snapshots.get(args[0]) || null;
      return mode === "first" ? s : { results: s ? [s] : [] };
    }
    if (q.startsWith("INSERT OR REPLACE INTO snapshots")) {
      const [vault_id, seq, created_ms, cipher_b64] = args;
      snapshots.set(vault_id, { vault_id, seq, created_ms, cipher_b64 });
      return { success: true };
    }
    if (q.startsWith("SELECT 1 AS ok FROM deltas WHERE vault_id")) {
      const [vault_id, device_id, client_id] = args;
      const hit = deltas.some((d) => d.vault_id === vault_id && d.device_id === device_id && d.client_id === client_id);
      return hit ? { ok: 1 } : null;
    }
    if (q.startsWith("INSERT INTO deltas")) {
      const [vault_id, seq, device_id, client_id, created_ms, cipher_b64] = args;
      deltas.push({ vault_id, seq, device_id, client_id, created_ms, cipher_b64 });
      return { success: true };
    }
    if (q.startsWith("DELETE FROM deltas WHERE vault_id")) {
      const [vault_id, beforeSeq] = args;
      for (let i = deltas.length - 1; i >= 0; i--) {
        if (deltas[i].vault_id === vault_id && deltas[i].seq < beforeSeq) {
          deltas.splice(i, 1);
        }
      }
      return { success: true };
    }
    if (q.includes("FROM deltas WHERE vault_id = ?1 AND seq > ?2 AND device_id != ?3")) {
      const [vault_id, since, device_id] = args;
      const results = deltas
        .filter((d) => d.vault_id === vault_id && d.seq > since && d.device_id !== device_id)
        .sort((a, b) => a.seq - b.seq);
      return { results };
    }
    if (q.includes("FROM deltas WHERE vault_id = ?1 AND seq > ?2")) {
      const [vault_id, since] = args;
      const results = deltas.filter((d) => d.vault_id === vault_id && d.seq > since).sort((a, b) => a.seq - b.seq);
      return { results };
    }
    throw new Error(`Unhandled SQL in mock: ${q}`);
  }

  return {
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...b) {
          args = b;
          return stmt;
        },
        async first() {
          return exec(sql, args, "first");
        },
        async all() {
          return exec(sql, args, "all");
        },
        async run() {
          return exec(sql, args, "run");
        },
        _execNow() {
          return exec(sql, args, "run");
        },
      };
      return stmt;
    },
    async batch(stmts) {
      return stmts.map((s) => s._execNow());
    },
  };
}

const VAULT = "a".repeat(32);
const TOKEN = "secret-auth-token-0123456789";

function headers(token = TOKEN, extra = {}) {
  return {
    "content-type": "application/json",
    "x-holo-vault": VAULT,
    authorization: `Bearer ${token}`,
    ...extra,
  };
}

test("health, multi-device sync, idempotency, restore snapshot, and auth checks", async () => {
  const env = { DB: makeD1Mock() };

  // Health endpoint
  const h = await worker.fetch(new Request("https://sync.example/v1/health"), env);
  assert.equal(h.status, 200);
  const hb = await h.json();
  assert.equal(hb.ok, true);

  // Device A pushes delta d1 + initial snapshot
  const p1 = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({
        device_id: "ios-1",
        since: 0,
        deltas: [{ client_id: "c1", created_ms: 1000, cipher_b64: "CIPHER_1" }],
        snapshot: { created_ms: 1000, cipher_b64: "SNAP_1" },
      }),
    }),
    env
  );
  assert.equal(p1.status, 200);
  const r1 = await p1.json();
  assert.equal(r1.head_seq, 2);
  assert.equal(r1.acked, 1);

  // Device B pushes delta d2, receives snapshot from seq 2 (or deltas after snapshot)
  const p2 = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({
        device_id: "desk-1",
        since: 0,
        deltas: [{ client_id: "c2", created_ms: 2000, cipher_b64: "CIPHER_2" }],
      }),
    }),
    env
  );
  const r2 = await p2.json();
  assert.equal(r2.head_seq, 3);
  assert.equal(r2.snapshot.cipher_b64, "SNAP_1");
  assert.equal(r2.deltas.length, 0);

  // Duplicate delta retry from Device B does not advance seq
  const p2Retry = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({
        device_id: "desk-1",
        since: 3,
        deltas: [{ client_id: "c2", created_ms: 2000, cipher_b64: "CIPHER_2" }],
      }),
    }),
    env
  );
  const r2Retry = await p2Retry.json();
  assert.equal(r2Retry.head_seq, 3);
  assert.equal(r2Retry.acked, 1);

  // Brand new Device C restores with GET /v1/sync?since=0 -> snapshot + delta seq 3
  const g3 = await worker.fetch(new Request("https://sync.example/v1/sync?since=0", { headers: headers() }), env);
  const r3 = await g3.json();
  assert.equal(r3.head_seq, 3);
  assert.equal(r3.snapshot.cipher_b64, "SNAP_1");
  assert.equal(r3.deltas.length, 1);
  assert.equal(r3.deltas[0].seq, 3);

  // Wrong passphrase rejected
  const bad = await worker.fetch(
    new Request("https://sync.example/v1/sync?since=0", { headers: headers("wrong-passphrase-12345") }),
    env
  );
  assert.equal(bad.status, 401);
});

test("optional SYNC_ACCESS_KEY gates worker access", async () => {
  const env = { DB: makeD1Mock(), SYNC_ACCESS_KEY: "my-gate-secret" };
  const denied = await worker.fetch(
    new Request("https://sync.example/v1/sync?since=0", {
      headers: headers(TOKEN, { "cf-connecting-ip": "198.51.100.10" }),
    }),
    env
  );
  assert.equal(denied.status, 403);
  const ok = await worker.fetch(
    new Request("https://sync.example/v1/sync?since=0", {
      headers: headers(TOKEN, {
        "x-holo-access": "my-gate-secret",
        "cf-connecting-ip": "198.51.100.10",
      }),
    }),
    env
  );
  assert.equal(ok.status, 200);
});

test("attacker with valid SYNC_ACCESS_KEY cannot steal, corrupt, flood vaults, or brute-force", async () => {
  const env = {
    DB: makeD1Mock(),
    SYNC_ACCESS_KEY: "shared-gate-secret",
    SYNC_MAX_VAULTS: "1",
  };
  const victimHeaders = (extra = {}) =>
    headers(TOKEN, { "x-holo-access": "shared-gate-secret", "cf-connecting-ip": "203.0.113.1", ...extra });
  const attackerHeaders = (vault = VAULT, tok = "attacker-token-0000000000", ip = "203.0.113.99") => ({
    "content-type": "application/json",
    "x-holo-access": "shared-gate-secret",
    "x-holo-vault": vault,
    authorization: `Bearer ${tok}`,
    "cf-connecting-ip": ip,
  });

  // Victim writes initial encrypted snapshot
  const seed = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: victimHeaders(),
      body: JSON.stringify({
        device_id: "victim-phone",
        since: 0,
        deltas: [{ client_id: "d1", created_ms: 1, cipher_b64: "CIPHER_SECRET" }],
        snapshot: { created_ms: 1, cipher_b64: "SNAP_SECRET" },
      }),
    }),
    env
  );
  assert.equal(seed.status, 200);

  // Attacker WITH valid API key cannot steal or overwrite victim's vault
  const steal = await worker.fetch(
    new Request("https://sync.example/v1/sync?since=0", { headers: attackerHeaders() }),
    env
  );
  assert.equal(steal.status, 401);
  assert.equal((await steal.text()).includes("SECRET"), false);

  const corrupt = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: attackerHeaders(),
      body: JSON.stringify({
        device_id: "evil",
        since: 0,
        deltas: [],
        snapshot: { created_ms: 2, cipher_b64: "CORRUPTED" },
      }),
    }),
    env
  );
  assert.equal(corrupt.status, 401);

  // Victim vault remained intact
  const check = await worker.fetch(
    new Request("https://sync.example/v1/sync?since=0", { headers: victimHeaders() }),
    env
  );
  assert.equal(check.status, 200);
  const checkJson = await check.json();
  assert.equal(checkJson.snapshot.cipher_b64, "SNAP_SECRET");

  // Attacker WITH valid API key cannot create spam vaults past SYNC_MAX_VAULTS / SYNC_ALLOW_NEW_VAULTS
  const spamVault = "b".repeat(32);
  const spam = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: attackerHeaders(spamVault),
      body: JSON.stringify({ device_id: "bot", since: 0, deltas: [], snapshot: { created_ms: 2, cipher_b64: "SPAM" } }),
    }),
    env
  );
  assert.equal(spam.status, 403);

  // Explicit SYNC_ALLOW_NEW_VAULTS = "false" blocks unknown vaults too
  const lockedEnv = { ...env, SYNC_MAX_VAULTS: "0", SYNC_ALLOW_NEW_VAULTS: "false" };
  const locked = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: attackerHeaders(spamVault, "attacker-token-0000000000", "203.0.113.100"),
      body: JSON.stringify({ device_id: "bot", since: 0, deltas: [] }),
    }),
    lockedEnv
  );
  assert.equal(locked.status, 403);

  // Oversized body rejected cleanly with 413
  const big = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: victimHeaders(),
      body: "X".repeat(8 * 1024 * 1024 + 16),
    }),
    env
  );
  assert.equal(big.status, 413);

  // Brute force from one IP hits 429 rate limit
  let saw429 = false;
  for (let i = 0; i < 12; i++) {
    const r = await worker.fetch(
      new Request("https://sync.example/v1/sync?since=0", {
        headers: attackerHeaders(VAULT, `guess-${i}-00000000000000`, "203.0.113.200"),
      }),
      env
    );
    if (r.status === 429) {
      saw429 = true;
      break;
    }
  }
  assert.equal(saw429, true);
});

test("R2 cloud cache endpoints store, fetch, and enforce vault auth", async () => {
  const r2Store = new Map();
  const mockR2 = {
    async get(key) {
      const buf = r2Store.get(key);
      if (!buf) return null;
      return { body: buf };
    },
    async put(key, val) {
      r2Store.set(key, new Uint8Array(val));
    },
  };
  const env = { DB: makeD1Mock(), CACHE_BUCKET: mockR2 };

  // Health reports cloud_cache: true
  const h = await worker.fetch(new Request("https://sync.example/v1/health"), env);
  assert.equal(h.status, 200);
  const hj = await h.json();
  assert.equal(hj.cloud_cache, true);

  const vault = "abcdef0123456789abcdef0123456789";
  const hdrs = {
    "x-holo-vault": vault,
    authorization: "Bearer secret-cache-token-123456",
  };
  const key = "f".repeat(64);

  // Initialize vault
  const init = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: { ...hdrs, "content-type": "application/json" },
      body: JSON.stringify({ device_id: "phone", since: 0, deltas: [] }),
    }),
    env
  );
  assert.equal(init.status, 200);

  // Miss returns 404
  const miss = await worker.fetch(new Request(`https://sync.example/v1/cache/${key}`, { headers: hdrs }), env);
  assert.equal(miss.status, 404);

  // Upload handshake returns mode: direct
  const up = await worker.fetch(
    new Request(`https://sync.example/v1/cache/${key}/upload?size=5`, { method: "POST", headers: hdrs }),
    env
  );
  assert.equal(up.status, 200);
  assert.equal((await up.json()).mode, "direct");

  // PUT stores ciphertext, GET returns identical bytes
  const payload = new Uint8Array([0x48, 0x43, 0x43, 0x31, 0x99]);
  const put = await worker.fetch(
    new Request(`https://sync.example/v1/cache/${key}`, { method: "PUT", headers: hdrs, body: payload }),
    env
  );
  assert.equal(put.status, 204);

  const hit = await worker.fetch(new Request(`https://sync.example/v1/cache/${key}`, { headers: hdrs }), env);
  assert.equal(hit.status, 200);
  assert.deepEqual(new Uint8Array(await hit.arrayBuffer()), payload);

  // Wrong passphrase cannot read cached blob
  const steal = await worker.fetch(
    new Request(`https://sync.example/v1/cache/${key}`, {
      headers: { "x-holo-vault": vault, authorization: "Bearer attacker-wrong-token-123" },
    }),
    env
  );
  assert.equal(steal.status, 401);
});

test("Worker tee-fetch fetches upstream, encrypts HCC2 AES-GCM into R2, and serves HIT on repeat", async () => {
  const r2Store = new Map();
  const mockR2 = {
    async get(key) {
      const buf = r2Store.get(key);
      if (!buf) return null;
      return { body: buf };
    },
    async put(key, val) {
      r2Store.set(key, new Uint8Array(val));
    },
  };
  const env = { DB: makeD1Mock(), CACHE_BUCKET: mockR2 };
  const vault = "11223344556677889900aabbccddeeff";
  const cacheKeyHex = "42".repeat(32);
  const hdrs = {
    "x-holo-vault": vault,
    authorization: "Bearer tee-fetch-token-0123456789",
    "x-holo-cache-key": cacheKeyHex,
    "content-type": "application/json",
  };
  const key = "e".repeat(64);

  // Initialize vault
  const init = await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: { "x-holo-vault": vault, authorization: hdrs.authorization, "content-type": "application/json" },
      body: JSON.stringify({ device_id: "phone", since: 0, deltas: [] }),
    }),
    env
  );
  assert.equal(init.status, 200);

  // SSRF to localhost/private IP rejected with 400
  const ssrf = await worker.fetch(
    new Request(`https://sync.example/v1/cache/${key}/fetch`, {
      method: "POST",
      headers: hdrs,
      body: JSON.stringify({ url: "http://192.168.1.1/admin.jpg", headers: [] }),
    }),
    env
  );
  assert.equal(ssrf.status, 400);

  // Mock global fetch for upstream JPEG
  const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xaa, 0xbb]);
  let upstreamCalls = 0;
  let sawSecretHeader = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    upstreamCalls += 1;
    const h = opts?.headers;
    if (h?.get("authorization") || h?.get("x-holo-vault") || h?.get("x-holo-cache-key")) {
      sawSecretHeader = true;
    }
    return new Response(fakeJpeg, { status: 200, headers: { "content-type": "image/jpeg" } });
  };
  const bgPromises = [];
  const ctx = { waitUntil: (p) => bgPromises.push(p) };
  try {
    // 1. First request = MISS -> fetches upstream once, returns HCC2 ciphertext, stores to R2 via waitUntil
    const r1 = await worker.fetch(
      new Request(`https://sync.example/v1/cache/${key}/fetch`, {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify({ url: "https://cdn.example.com/page1.jpg", headers: [["Referer", "https://example.com/"]] }),
      }),
      env,
      ctx
    );
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get("x-holo-cache"), "MISS");
    assert.equal(upstreamCalls, 1);
    assert.equal(sawSecretHeader, false);
    const enc1 = new Uint8Array(await r1.arrayBuffer());
    assert.equal(new TextDecoder().decode(enc1.slice(0, 4)), "HCC2");
    await Promise.all(bgPromises);

    // Verify stored R2 object is encrypted (does NOT start with JPEG magic FF D8 FF)
    const stored = r2Store.get(`v1/${vault}/${key}.bin`);
    assert.ok(stored && stored.byteLength === enc1.byteLength);
    assert.notEqual(stored[0], 0xff);

    // Decrypt using WebCrypto AES-256-GCM to verify exact plaintext roundtrip
    const rawKey = new Uint8Array(32).fill(0x42);
    const ck = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
    const decrypted = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: stored.slice(4, 16), additionalData: new TextEncoder().encode(`HOLO-CACHE-V2:${key}`) },
        ck,
        stored.slice(16)
      )
    );
    assert.deepEqual(decrypted, fakeJpeg);

    // 2. Second request = HIT -> served directly from R2 with ZERO upstream calls!
    const r2 = await worker.fetch(
      new Request(`https://sync.example/v1/cache/${key}/fetch`, {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify({ url: "https://cdn.example.com/page1.jpg", headers: [] }),
      }),
      env,
      ctx
    );
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get("x-holo-cache"), "HIT");
    assert.equal(upstreamCalls, 1);
    assert.deepEqual(new Uint8Array(await r2.arrayBuffer()), stored);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("health capabilities and /v1/verify checklist states", async () => {
  const db = makeD1Mock();
  const r2Mock = { get: async () => null, put: async () => {} };
  const env = { DB: db, SYNC_ACCESS_KEY: "gate-123", CACHE_BUCKET: r2Mock };

  // Rich health payload
  const h = await (await worker.fetch(new Request("https://sync.example/v1/health"), env)).json();
  assert.equal(h.access_key_required, true);
  assert.equal(h.cache.enabled, true);
  assert.equal(h.cache.backend, "r2");
  assert.equal(h.cache.tee_fetch, true);
  assert.equal(h.episodes_remote, false);

  // Wrong access key -> 403
  const vBadKey = await worker.fetch(
    new Request("https://sync.example/v1/verify", { headers: { "x-holo-access": "wrong" } }),
    env
  );
  assert.equal(vBadKey.status, 403);

  // Valid access key, no passphrase yet -> missing_passphrase
  const vNoPass = await (
    await worker.fetch(
      new Request("https://sync.example/v1/verify", { headers: { "x-holo-access": "gate-123" } }),
      env
    )
  ).json();
  assert.equal(vNoPass.access_key_ok, true);
  assert.equal(vNoPass.vault_status, "missing_passphrase");
  assert.equal(vNoPass.cache_status, "ready");

  // New vault
  const vNew = await (
    await worker.fetch(
      new Request("https://sync.example/v1/verify", { headers: headers(TOKEN, { "x-holo-access": "gate-123" }) }),
      env
    )
  ).json();
  assert.equal(vNew.ok, true);
  assert.equal(vNew.vault_status, "new_vault");

  // Seed vault, then verify ready vs wrong passphrase
  await worker.fetch(
    new Request("https://sync.example/v1/sync", {
      method: "POST",
      headers: headers(TOKEN, { "x-holo-access": "gate-123" }),
      body: JSON.stringify({ device_id: "d1", since: 0, deltas: [], snapshot: { created_ms: 1, cipher_b64: "SNAP" } }),
    }),
    env
  );
  const vReady = await (
    await worker.fetch(
      new Request("https://sync.example/v1/verify", { headers: headers(TOKEN, { "x-holo-access": "gate-123" }) }),
      env
    )
  ).json();
  assert.equal(vReady.ok, true);
  assert.equal(vReady.vault_status, "ready");
  assert.equal(vReady.head_seq, 1);

  const vWrong = await worker.fetch(
    new Request("https://sync.example/v1/verify", { headers: headers("wrong-passphrase-12345", { "x-holo-access": "gate-123" }) }),
    env
  );
  assert.equal(vWrong.status, 401);
});
