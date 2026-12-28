# holo-sync

Optional, zero-knowledge **DIY Sync Server** for [Holo Manga](https://github.com/holo-collab/holo-manga).

Syncs your **library, reading/watching progress, history, categories, extension repo URLs, and tracker links** across Desktop, Android, and iOS — and lets you restore everything onto a new device just by pointing it to your server and entering your Sync Passphrase.

- **Optional:** Holo Manga works completely offline/standalone without configuring sync.
- **Zero-knowledge E2EE:** Every delta and snapshot is compressed and encrypted (`XChaCha20-Poly1305` + `Argon2id`) on the client before upload. The server only ever stores opaque base64 ciphertext.
- **Two identical backends sharing one HTTP v1 protocol:**
  1. **Cloudflare Free Tier (`worker/`)**: Cloudflare Worker + D1 SQLite (5M reads / 100k writes per day free) + optional **R2** zero-upload `HCC2` (`AES-256-GCM`) media cache.
  2. **Home Self-Hosted (`server/`)**: Single **unified** Rust binary (`tiny_http` + bundled SQLite) with **both Tailscale and Cloudflare Tunnel built in** on Linux, macOS, and Android (plus small per-variant binaries for OpenWrt `mipsel_24kc`), or Docker container.

> **Looking for 24/7 library updates, auto-downloads, `.tachibk` backups, HLS video caching, or one-click PC hosting?** Use **[Holo Server](https://github.com/holo-collab/holo-manga/blob/master/docs/holo-server.md)** (built right into Holo Desktop or standalone headless binary).

---

## Quick Interactive Install (OpenWrt, Termux, Linux, macOS)

Run one command on the device where you want to host `holo-sync`. The 3-step guided wizard preserves existing config/DB/keys on re-runs, downloads the unified binary on non-OpenWrt hosts (or small per-variant binaries on OpenWrt `mipsel_24kc`), lets you pick **Cache mode** (`None`, `Local Disk`, or `S3 / R2`), **Remote access** (LAN-only, Tailscale, or Cloudflare Tunnel), sets up the background service, runs `--check`, and prints a scannable **Setup QR**:

```sh
curl -fsSL https://raw.githubusercontent.com/holo-collab/holo-sync/main/install.sh | sh
```

*(On OpenWrt routers without `curl`, use BusyBox `wget` instead:)*

```sh
wget -qO- https://raw.githubusercontent.com/holo-collab/holo-sync/main/install.sh | sh
```

To reconfigure an existing install (preserving your DB and access key), verify health, or reprint your Setup QR:

```sh
holo-sync-server --setup --env /path/to/holo-sync.env
holo-sync-server --check
holo-sync-server --qr
```

To remove the installed binary and service later (keeping your database file safe):

```sh
curl -fsSL https://raw.githubusercontent.com/holo-collab/holo-sync/main/install.sh | sh -s -- --uninstall
```

### First-Time Setup in Holo Manga (`Sync & cache`)
Once setup finishes, open **Holo Manga -> More -> Settings -> Data and storage -> Sync & cache** on your devices:
1. **Scan setup QR** (phone) or **Paste** setup link (desktop): scans `holosync://setup?url=...&lan=...&key=...` to auto-fill Server address, optional Local Wi-Fi address, and Access Key. *(The QR code **never** includes your Sync Passphrase.)*
2. **Sync Passphrase (`>= 12` chars):** Create your own passphrase on your **first device**. It derives **both** your vault identifier and your E2EE encryption key locally — enter the **exact same passphrase** on your other phones/desktops to share or restore the same library & history.
3. **Verify setup:** Runs automatically once per credential change (event-driven, `0.0%` idle CPU) and checks reachability, access key, vault status, and server media cache capabilities (`/v1/verify`).
4. **Server media cache (E2EE):** Unlocks automatically once your server reports a configured Disk or S3/R2 cache. On sync-only servers, the toggle stays dimmed/locked OFF.

---

## Option A: Deploy Free on Cloudflare Workers + D1 (+ Optional R2 Cache)

### Guided Setup (Recommended)
```bash
cd worker
npm install
npm run setup
```
`worker/setup.sh` handles Cloudflare login, D1 creation & schema migration, optional R2 bucket binding for zero-upload `HCC2` (`AES-256-GCM`) caching, optional `SYNC_ACCESS_KEY` secret, deployment, live `/v1/health` + `/v1/verify` check, and prints a scannable **Setup QR** right in your terminal.

### Manual Setup
1. Install dependencies:
   ```bash
   cd worker
   npm install
   ```
2. Log in to Cloudflare & create your free D1 database:
   ```bash
   npx wrangler login
   npx wrangler d1 create holo-sync
   ```
3. Paste the printed `database_id` into `worker/wrangler.toml`, then initialize the schema:
   ```bash
   npx wrangler d1 execute holo-sync --remote --file=../schema.sql
   ```
4. Deploy:
   ```bash
   npx wrangler deploy
   ```
   *(Optional)* Add an access gate key so only your devices can create/write vaults on your Worker URL:
   ```bash
   npx wrangler secret put SYNC_ACCESS_KEY
   ```

---

## E2EE Media Cache Backends (`v0.2.0+`)

Phones **never upload images** to the server. On a cache miss, the server fetches upstream once, encrypts the bytes in RAM using **`HCC2` (`AES-256-GCM`)** under a vault-derived cache-only key, stores only ciphertext, and streams it back in a single roundtrip.

| Env Variable | Values / Default | Purpose |
| --- | --- | --- |
| `SYNC_CACHE_MODE` | `none` (default), `disk`, `s3` | Selects cache backend (`none` = sync only) |
| `SYNC_CACHE_DIR` | `./data/cache` | Folder for Local Disk E2EE cache (`SYNC_CACHE_MODE=disk`) |
| `SYNC_CACHE_MAX_GB` | `10` | Bounded LRU disk cap in GB |
| `SYNC_CACHE_S3_ENDPOINT` | `https://...` | S3 / Cloudflare R2 endpoint (`SYNC_CACHE_MODE=s3`) |
| `SYNC_CACHE_S3_BUCKET` | `holo-sync-cache` | Bucket name |
| `SYNC_CACHE_S3_REGION` | `auto` | Region (`auto` for Cloudflare R2) |
| `SYNC_CACHE_S3_ACCESS_KEY` | *(required for s3)* | S3 / R2 Access Key ID |
| `SYNC_CACHE_S3_SECRET_KEY` | *(required for s3)* | S3 / R2 Secret Access Key |
| `SYNC_PUBLIC_URL` | *(optional)* | Remote URL embedded into `--qr` alongside your local LAN fast-path |

> **Low-RAM hosts:** When `SYNC_LOW_RAM=true`, object caching is capped at 8 MiB and upstream fetches are serialized to stay friendly on routers.

---

## Option B: Self-Host at Home (Docker or Native Binary)

### With Docker Compose
```bash
docker compose up -d --build
```
Your server listens on port `8787` (`http://<your-lan-ip>:8787`) and stores `data/holo-sync.db`.

### Native Binary
```bash
cd server
SYNC_BIND=0.0.0.0:8787 SYNC_DB=./holo-sync.db cargo run --release
```

Expose securely outside your LAN with **Tailscale**, a reverse proxy (Caddy/Nginx), or a **Cloudflare Tunnel** (`cloudflared tunnel`).

---

## Option C: Self-Host on Android (Termux)

The Rust server compiles and runs natively inside **Termux** (`server/` uses pure Rust + bundled SQLite — no OpenSSL, Tokio, or Cloudflare `workerd` runtime required):

```bash
pkg update && pkg install -y rust clang git
git clone https://github.com/holo-collab/holo-sync.git
cd holo-sync/server
cargo build --release

# Keep CPU awake in background and keep SQLite DB inside Termux $HOME (not /sdcard)
termux-wake-lock
SYNC_BIND=0.0.0.0:8787 SYNC_DB="$HOME/holo-sync.db" ./target/release/holo-sync-server
```

You can also cross-compile a standalone ARM64 binary from a Linux host with Android NDK (`./server/build-android.sh`) and run `dist/holo-sync-server-android-arm64` inside Termux `$HOME`.

- **Storage rule:** Always put `SYNC_DB` in Termux `$HOME` (not `/sdcard`), because Android shared storage blocks SQLite WAL locking (`-shm`/`-wal`).
- **Background & auto-start:** Disable Android battery optimization for Termux, use ports `>= 1024` (such as `8787`), and optionally add `~/.termux/boot/holo-sync.sh` with **Termux:Boot**:
  ```bash
  #!/data/data/com.termux/files/usr/bin/sh
  termux-wake-lock
  export SYNC_BIND=0.0.0.0:8787
  export SYNC_DB="$HOME/holo-sync.db"
  export SYNC_ALLOW_NEW_VAULTS=false
  exec "$HOME/holo-sync/server/target/release/holo-sync-server" >> "$HOME/holo-sync.log" 2>&1
  ```

---

## Option D: Low-RAM / OpenWrt Routers

Enable **`SYNC_LOW_RAM=true`** for routers and constrained devices (verified at **~2.6 MB idle RSS / ~4.4 MB peak RSS** on OpenWrt `ramips/mt7621`):

- Drops raw upload JSON buffers immediately after parsing
- Lowers SQLite cache to `256 KiB` (`mmap_size = 0`, `PRAGMA shrink_memory` after sync calls)
- Uses single-threaded accept handling (no per-request OS thread stacks)
- Defaults to `SYNC_JOURNAL_MODE=delete` (avoids keeping persistent `-wal`/`-shm` files on small flash)
- Caps default upload limits to `2 MiB` (`SYNC_MAX_BODY_KB=2048`, `SYNC_MAX_SNAPSHOT_KB=1500`) — override via env vars if needed

```bash
SYNC_LOW_RAM=true SYNC_BIND=192.168.1.1:8787 SYNC_DB=/overlay/holo-sync/holo-sync.db ./holo-sync-server
```

*(Bind to your router's LAN IP or WireGuard/Tailscale interface rather than exposing plain HTTP to WAN.)*

### Embedded Rust Cloudflare Tunnel (included in unified binary)
On Linux, macOS, and Android, the unified release binary already includes Cloudflare Tunnel (powered by [`libcfd`](https://github.com/apersomany/libcfd)). On OpenWrt `mipsel_24kc`, use the `-cloudflare` binary (or build with `--features cloudflare-tunnel`):
- `SYNC_CF_TOKEN`: Cloudflare Zero Trust tunnel connector token (or path to `credentials.json`)
- `SYNC_CF_QUICK=true`: Temporary `https://*.trycloudflare.com` tunnel for testing (no domain needed)
- `SYNC_CF_TRANSPORT=auto|http2|quic`: Edge transport (default `auto`)
- `SYNC_BIND=none`: Optional; disables the local HTTP listener if you only want the Cloudflare Tunnel

```bash
SYNC_LOW_RAM=true SYNC_BIND=192.168.1.1:8787 SYNC_ACCESS_KEY="my-secret" SYNC_CF_TOKEN="<token>" ./holo-sync-server
```

### Embedded Rust Tailscale Mesh (included in unified binary)
On Linux, macOS, and Android, the unified release binary already includes Tailscale mesh (powered by [`arkitekt-mesh`](https://github.com/arkitektio/arkitekt-mesh)). On OpenWrt `mipsel_24kc`, use the `-tailscale` binary (or build with `--features tailscale-mesh`):
- `SYNC_TS_ENABLED=true`: Joins the tailnet (also auto-enabled when `SYNC_TS_AUTH_KEY` or `SYNC_TS_CONTROL_URL` is set)
- `SYNC_TS_AUTH_KEY`: Tailscale auth key (`tskey-auth-...`) for headless first join (or omit and approve the printed login URL once)
- `SYNC_TS_HOSTNAME`: Node name on your tailnet (default `holo-sync`)
- `SYNC_TS_PORT`: TCP port inside the tailnet (defaults to the `SYNC_BIND` port or `8787`)
- `SYNC_TS_IDENTITY`: Path to persisted node identity JSON (default: `<db_dir>/tailscale-identity.json`)
- `SYNC_TS_CONTROL_URL`: Control server URL (default `https://controlplane.tailscale.com`, also works with Headscale)
- `SYNC_BIND=none`: Optional; disables the LAN HTTP listener if you only want Tailscale access

```bash
SYNC_LOW_RAM=true SYNC_BIND=none SYNC_TS_HOSTNAME=holo-router SYNC_TS_AUTH_KEY="tskey-auth-..." SYNC_DB=/overlay/holo-sync/holo-sync.db ./holo-sync-server
```

---

## Security & Quota Hardening
- **Minimum 12-character passphrase:** Holo Manga requires >= 12 characters for your Sync Passphrase (Argon2id + XChaCha20-Poly1305).
- **Rate limiting & size limits:** Both servers reject >8 MiB bodies cleanly (`413`) before allocating unbounded RAM and lock out IPs after 10 consecutive failed auth attempts in 60s (`429`).
- **Lock vault creation (recommended for personal servers):** After your first device seeds its vault, set:
  - `SYNC_ALLOW_NEW_VAULTS=false` (or `SYNC_MAX_VAULTS=1` / `SYNC_ALLOWED_VAULTS=<hex_id>`)
  This prevents anyone who learns your URL + `SYNC_ACCESS_KEY` from creating spam vaults or burning your Cloudflare D1 free quota.

---

## API Overview (`v1`)
- `GET /v1/health` -> `{ ok, server: "holo-sync", version: 1, backend, access_key_required, cache: { enabled, backend, cap_mb, hls_enabled, hls_cap_mb, max_object_bytes, tee_fetch }, episodes_remote }`
- `GET /v1/verify` -> Rate-limited authenticated setup check returning `{ ok, access_key_ok, vault_status, head_seq, cache_status, cache_error, cache, episodes_remote }` (used by **Verify setup** in Holo Manga)
- `GET /v1/sync?since=<seq>&device=<id>`
  - Headers: `X-Holo-Vault: <vault_id_hex>`, `Authorization: Bearer <auth_token>` (plus optional `X-Holo-Access`)
  - Returns `{ head_seq, snapshot, deltas }` (if `since == 0` or behind latest snapshot, returns latest encrypted snapshot + only deltas newer than `snapshot.seq`).
- `POST /v1/sync`
  - Body: `{ device_id, since, deltas: [{ client_id, created_ms, cipher_b64 }], snapshot?: { created_ms, cipher_b64 } }`
  - Deduplicates by `(vault_id, device_id, client_id)` and returns `{ head_seq, acked, snapshot, deltas }` from other devices.
- `POST /v1/cache/<key>/fetch` & `GET /v1/cache/<key>`
  - Zero-upload E2EE media cache endpoints (`HCC2` `AES-256-GCM`). On a miss, `POST .../fetch` fetches upstream server-side, validates image magic bytes, encrypts in RAM, stores to Disk or S3/R2, and returns the ciphertext.
