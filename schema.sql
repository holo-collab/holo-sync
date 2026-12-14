-- Shared SQLite / Cloudflare D1 schema for holo-sync v1

CREATE TABLE IF NOT EXISTS vaults (
    vault_id TEXT PRIMARY KEY,
    auth_hash TEXT NOT NULL,
    head_seq INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    vault_id TEXT PRIMARY KEY REFERENCES vaults(vault_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    cipher_b64 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deltas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    cipher_b64 TEXT NOT NULL,
    UNIQUE(vault_id, seq),
    UNIQUE(vault_id, device_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_deltas_vault_seq ON deltas(vault_id, seq);
