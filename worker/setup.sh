#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

say() { printf '%s\n' "$*"; }
ask() {
  local prompt="$1" def="${2:-}" ans=""
  if [ -n "$def" ]; then
    read -r -p "$prompt [$def]: " ans || ans=""
  else
    read -r -p "$prompt: " ans || ans=""
  fi
  printf '%s' "${ans:-$def}"
}
ask_yn() {
  local prompt="$1" def="$2" hint="y/N" ans=""
  [ "$def" = "y" ] && hint="Y/n"
  read -r -p "$prompt ($hint): " ans || ans=""
  ans="${ans:-$def}"
  [[ "$ans" =~ ^[Yy] ]]
}

say ""
say "============================================================"
say "  holo-sync Cloudflare Worker Guided Setup"
say "============================================================"

if ! command -v node >/dev/null 2>&1; then
  say "Error: node is required." >&2
  exit 1
fi
if [ ! -d node_modules ]; then
  say "Installing dependencies..."
  npm install
fi

if ! npx wrangler whoami >/dev/null 2>&1; then
  say "Logging in to Cloudflare..."
  npx wrangler login
fi

DB_NAME="$(ask "D1 database name" "holo-sync")"
say ""
say "--- Step 1/4: Cloudflare D1 database ($DB_NAME) ---"
DB_JSON="$(npx wrangler d1 list --json 2>/dev/null || echo '[]')"
DB_ID="$(DB_JSON="$DB_JSON" DB_NAME="$DB_NAME" node -e '
  const list = JSON.parse(process.env.DB_JSON || "[]");
  const hit = list.find(d => d.name === process.env.DB_NAME);
  if (hit) process.stdout.write(hit.uuid || hit.id || "");
')"
if [ -z "$DB_ID" ]; then
  say "Creating D1 database '$DB_NAME'..."
  OUT="$(npx wrangler d1 create "$DB_NAME")"
  DB_ID="$(printf '%s\n' "$OUT" | sed -n 's/.*database_id[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$DB_ID" ] || { say "Error: could not parse database_id from wrangler output." >&2; exit 1; }
else
  say "Reusing existing D1 database '$DB_NAME' ($DB_ID)."
fi

WORKER_NAME="$(ask "Worker name" "holo-sync")"
USE_R2="0"
R2_BUCKET=""
say ""
say "--- Step 2/4: Optional Cloudflare R2 E2EE Media Cache ---"
say "Caches encrypted covers & manga pages at \$0 egress (10 GB free tier)."
if ask_yn "Enable R2 E2EE media cache?" "y"; then
  USE_R2="1"
  R2_BUCKET="$(ask "R2 bucket name" "holo-sync-cache")"
  if ! npx wrangler r2 bucket list 2>/dev/null | grep -qE "^name:\s*${R2_BUCKET}$|\"${R2_BUCKET}\"|\b${R2_BUCKET}\b"; then
    say "Creating R2 bucket '$R2_BUCKET'..."
    npx wrangler r2 bucket create "$R2_BUCKET" || true
  else
    say "Reusing existing R2 bucket '$R2_BUCKET'."
  fi
fi

say ""
say "--- Writing wrangler.local.toml ---"
{
  printf 'name = "%s"\n' "$WORKER_NAME"
  printf 'main = "src/worker.js"\n'
  printf 'compatibility_date = "2026-01-01"\n\n'
  printf '[[d1_databases]]\n'
  printf 'binding = "DB"\n'
  printf 'database_name = "%s"\n' "$DB_NAME"
  printf 'database_id = "%s"\n' "$DB_ID"
  if [ "$USE_R2" = "1" ]; then
    printf '\n[[r2_buckets]]\n'
    printf 'binding = "CACHE_BUCKET"\n'
    printf 'bucket_name = "%s"\n' "$R2_BUCKET"
  fi
} > wrangler.local.toml

say "Applying ../schema.sql to D1 ($DB_NAME)..."
npx wrangler d1 execute "$DB_NAME" --remote --config wrangler.local.toml --file=../schema.sql

say ""
say "--- Step 3/4: Access Key & Deploy ---"
GEN_KEY="$(node -e 'const c=require("crypto");process.stdout.write(c.randomBytes(18).toString("base64url"));')"
ACCESS_KEY="$(ask "Access Key (Enter to generate, or 'keep' to keep existing, 'none' to skip)" "$GEN_KEY")"
if [ "$ACCESS_KEY" != "keep" ] && [ "$ACCESS_KEY" != "none" ] && [ -n "$ACCESS_KEY" ]; then
  printf '%s' "$ACCESS_KEY" | npx wrangler secret put SYNC_ACCESS_KEY --config wrangler.local.toml
fi

say "Deploying Worker..."
DEPLOY_OUT="$(npx wrangler deploy --config wrangler.local.toml 2>&1)"
printf '%s\n' "$DEPLOY_OUT"
WORKER_URL="$(printf '%s\n' "$DEPLOY_OUT" | grep -oE 'https://[a-zA-Z0-9._-]+\.workers\.dev' | head -n1 || true)"
if [ -z "$WORKER_URL" ]; then
  WORKER_URL="$(ask "Enter deployed Worker URL (https://...)")"
fi
WORKER_URL="${WORKER_URL%/}"

say ""
say "--- Step 4/4: Live Completion Check ---"
HEALTH_JSON="$(curl -fsSL --max-time 10 "$WORKER_URL/v1/health" 2>/dev/null || echo '')"
if [ -n "$HEALTH_JSON" ]; then
  printf '%s\n' "$HEALTH_JSON" | node -e '
    const fs=require("fs");
    const h=JSON.parse(fs.readFileSync(0,"utf8"));
    console.log("  [OK] /v1/health ok=" + h.ok + " backend=" + h.backend);
    console.log("  [OK] Access key required: " + (h.access_key_required ? "yes" : "no"));
    console.log("  [OK] Media cache: " + (h.cache?.enabled ? (h.cache.backend + " (E2EE)") : "disabled (sync only)"));
  '
else
  say "  [FAIL] Could not reach $WORKER_URL/v1/health"
fi

if [ "$ACCESS_KEY" != "keep" ] && [ "$ACCESS_KEY" != "none" ] && [ -n "$ACCESS_KEY" ]; then
  VERIFY_JSON="$(curl -fsSL --max-time 10 -H "X-Holo-Access: $ACCESS_KEY" "$WORKER_URL/v1/verify" 2>/dev/null || echo '')"
else
  VERIFY_JSON="$(curl -fsSL --max-time 10 "$WORKER_URL/v1/verify" 2>/dev/null || echo '')"
fi
if [ -n "$VERIFY_JSON" ]; then
  printf '%s\n' "$VERIFY_JSON" | node -e '
    const fs=require("fs");
    const v=JSON.parse(fs.readFileSync(0,"utf8"));
    console.log("  [" + (v.access_key_ok ? "OK" : "FAIL") + "] /v1/verify access_key_ok=" + v.access_key_ok + " cache_status=" + v.cache_status);
  '
else
  say "  [WARN] /v1/verify did not respond with 200 (check access key if you entered 'keep')"
fi

KEY_PARAM=""
if [ "$ACCESS_KEY" != "keep" ] && [ "$ACCESS_KEY" != "none" ] && [ -n "$ACCESS_KEY" ]; then
  KEY_PARAM="$ACCESS_KEY"
fi
SETUP_URI="$(WURL="$WORKER_URL" WKEY="$KEY_PARAM" node -e '
  const u = new URLSearchParams();
  u.set("url", process.env.WURL);
  if (process.env.WKEY) u.set("key", process.env.WKEY);
  process.stdout.write("holosync://setup?" + u.toString());
')"
say ""
say "Setup link (never includes your Sync Passphrase):"
say "  $SETUP_URI"
say ""
SETUP_URI="$SETUP_URI" node -e '
  try {
    const QR = require("qrcode");
    QR.toString(process.env.SETUP_URI, { type: "terminal", small: true }, (err, s) => {
      if (!err && s) process.stdout.write(s + "\n");
    });
  } catch {}
' 2>/dev/null || true
say "Open Holo Manga -> More -> Settings -> Data and storage -> Sync & cache -> Scan setup QR (or paste the link above)."
say "Then set your Sync Passphrase (>= 12 chars) on each device and tap Verify setup."
