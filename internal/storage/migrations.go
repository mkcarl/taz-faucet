package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const currentSchemaVersion = 1

const migrationV1SQL = `
CREATE TABLE schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (
    id                  TEXT PRIMARY KEY,
    token_hash          TEXT NOT NULL,
    address             TEXT NOT NULL,
    receiver_type       TEXT NOT NULL,
    receiver_key        TEXT NOT NULL,
    start_ip_key        TEXT NOT NULL,
    start_ip_prefix_key TEXT NOT NULL DEFAULT '',
    pow_algo            TEXT NOT NULL,
    challenge_hex       TEXT NOT NULL,
    current_work        INTEGER NOT NULL,
    prev_work           INTEGER NOT NULL DEFAULT 0,
    prev_work_until     INTEGER NOT NULL DEFAULT 0,
    accepted_shares     INTEGER NOT NULL DEFAULT 0,
    accumulated_zat     INTEGER NOT NULL DEFAULT 0,
    max_payout_zat      INTEGER NOT NULL,
    status              TEXT NOT NULL,
    claim_id            TEXT NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL,
    last_share_at       INTEGER NOT NULL DEFAULT 0,
    updated_at          INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_sessions_status_expires ON sessions(status, expires_at);
CREATE INDEX idx_sessions_receiver_key ON sessions(receiver_key, status);
CREATE INDEX idx_sessions_start_ip ON sessions(start_ip_key, created_at);

CREATE TABLE shares (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    share_index   INTEGER NOT NULL,
    challenge_hex TEXT NOT NULL,
    nonce_hex     TEXT NOT NULL,
    work          INTEGER NOT NULL,
    reward_zat    INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    UNIQUE(session_id, share_index),
    UNIQUE(session_id, challenge_hex)
) STRICT;

CREATE TABLE claims (
    id                  TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL DEFAULT '',
    address             TEXT NOT NULL,
    receiver_type       TEXT NOT NULL,
    receiver_key        TEXT NOT NULL,
    claim_ip_key        TEXT NOT NULL,
    start_ip_key        TEXT NOT NULL DEFAULT '',
    claim_ip_prefix_key TEXT NOT NULL DEFAULT '',
    start_ip_prefix_key TEXT NOT NULL DEFAULT '',
    amount_zat          INTEGER NOT NULL,
    status              TEXT NOT NULL,
    opid                TEXT NOT NULL DEFAULT '',
    txid                TEXT NOT NULL DEFAULT '',
    attempt_count       INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT NOT NULL DEFAULT '',
    next_attempt_at     INTEGER NOT NULL DEFAULT 0,
    lease_owner         TEXT NOT NULL DEFAULT '',
    lease_token         TEXT NOT NULL DEFAULT '',
    lease_epoch         INTEGER NOT NULL DEFAULT 0,
    lease_expires_at    INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    completed_at        INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE UNIQUE INDEX idx_claims_one_sending ON claims(status) WHERE status = 'sending';
CREATE INDEX idx_claims_queue ON claims(status, next_attempt_at, created_at);
CREATE INDEX idx_claims_cooldown_claim_ip ON claims(claim_ip_key, created_at);
CREATE INDEX idx_claims_cooldown_start_ip ON claims(start_ip_key, created_at);
CREATE INDEX idx_claims_cooldown_receiver ON claims(receiver_key, created_at);
CREATE INDEX idx_claims_prefix_created ON claims(claim_ip_prefix_key, created_at);
CREATE INDEX idx_claims_start_prefix_created ON claims(start_ip_prefix_key, created_at);
CREATE INDEX idx_claims_status_created ON claims(status, created_at);

CREATE TABLE claim_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id    TEXT NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
    from_status TEXT NOT NULL,
    to_status   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_claim_events_claim ON claim_events(claim_id, id);

CREATE TABLE node_status (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    chain_tip_height     INTEGER NOT NULL DEFAULT 0,
    wallet_synced_height INTEGER NOT NULL DEFAULT 0,
    tip_time             INTEGER NOT NULL DEFAULT 0,
    synced               INTEGER NOT NULL DEFAULT 0,
    spendable_zat        INTEGER NOT NULL DEFAULT 0,
    unconfirmed_zat      INTEGER NOT NULL DEFAULT 0,
    ready_note_count     INTEGER NOT NULL DEFAULT 0,
    last_error           TEXT NOT NULL DEFAULT '',
    updated_at           INTEGER NOT NULL DEFAULT 0
) STRICT;
`

func runMigrations(ctx context.Context, s *SQLiteStore) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var tableName string
		err := conn.QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'`,
		).Scan(&tableName)

		appliedVersion := 0
		if err == nil {
			err = conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&appliedVersion)
			if err != nil {
				return fmt.Errorf("read schema_migrations: %w", err)
			}
		} else if err != sql.ErrNoRows {
			return fmt.Errorf("check schema_migrations: %w", err)
		}

		if appliedVersion > currentSchemaVersion {
			return fmt.Errorf("unsupported schema version %d (binary supports up to %d)", appliedVersion, currentSchemaVersion)
		}
		if appliedVersion < 1 {
			if _, err := conn.ExecContext(ctx, migrationV1SQL); err != nil {
				return fmt.Errorf("apply migration v1: %w", err)
			}
			now := time.Now().Unix()
			if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?)`, now); err != nil {
				return fmt.Errorf("record migration v1: %w", err)
			}
		}
		return nil
	})
}
