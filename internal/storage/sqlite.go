package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	defaultPrevWorkGraceSeconds int64 = 10
	rollingWindowSeconds        int64 = 86400
)

// SQLiteStore implements ClaimQueue backed by pure-Go modernc.org/sqlite.
type SQLiteStore struct {
	dbPath string
	writer *sql.DB
	reader *sql.DB
}

var (
	_ ClaimQueue       = (*SQLiteStore)(nil)
	_ WorkerClaimQueue = (*SQLiteStore)(nil)
)

type commitAndReturnError struct {
	err error
}

func (e commitAndReturnError) Error() string {
	return e.err.Error()
}

func (e commitAndReturnError) Unwrap() error {
	return e.err
}

// HashSessionToken returns the lowercase hex SHA-256 digest of a raw session token.
func HashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// OpenSQLite opens (and creates/migrates if needed) the SQLite database at dbPath,
// configures the 1-connection writer pool and 4-connection ?mode=ro reader pool,
// verifies per-connection PRAGMAs, and runs schema migrations inside BEGIN IMMEDIATE.
func OpenSQLite(ctx context.Context, dbPath string) (*SQLiteStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("dbPath must not be empty")
	}
	if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") {
		return nil, errors.New(":memory: database cannot be shared across writer and ?mode=ro reader pools; use a temp file path")
	}

	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create db directory %q: %w", dir, err)
		}
	}

	writerDSN := buildSQLiteDSN(dbPath, false)
	writer, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open writer sqlite: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	writer.SetConnMaxLifetime(0)

	if err := verifyWriterPragmas(ctx, writer); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("verify writer pragmas: %w", err)
	}

	store := &SQLiteStore{
		dbPath: dbPath,
		writer: writer,
	}

	if err := runMigrations(ctx, store); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	readerDSN := buildSQLiteDSN(dbPath, true)
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open reader sqlite: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(4)
	reader.SetConnMaxLifetime(0)

	if err := verifyReaderPragmas(ctx, reader); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("verify reader pragmas: %w", err)
	}

	store.reader = reader
	return store, nil
}

// BackupDatabase performs an offline-safe online backup using VACUUM INTO on an
// existing database file without initializing an empty database if dbPath is missing.
func BackupDatabase(ctx context.Context, dbPath, destPath string) error {
	if strings.TrimSpace(dbPath) == "" {
		return errors.New("dbPath must not be empty")
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		return fmt.Errorf("stat source database %q: %w", dbPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("source database %q is a directory", dbPath)
	}

	if err := prepareBackupDest(destPath); err != nil {
		return err
	}

	dsn := buildSQLiteDSN(dbPath, false)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite for backup: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()

	if err := verifyWriterPragmas(ctx, db); err != nil {
		return fmt.Errorf("verify backup pragmas: %w", err)
	}

	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("vacuum into %q: %w", destPath, err)
	}

	outInfo, err := os.Stat(destPath)
	if err != nil {
		return fmt.Errorf("stat backup output %q: %w", destPath, err)
	}
	if outInfo.Size() == 0 {
		return fmt.Errorf("backup output %q is empty", destPath)
	}
	return nil
}

func buildSQLiteDSN(dbPath string, readOnly bool) string {
	slashPath := filepath.ToSlash(dbPath)
	params := url.Values{}
	if readOnly {
		params.Set("mode", "ro")
		params.Add("_pragma", "busy_timeout(5000)")
		params.Add("_pragma", "foreign_keys(ON)")
		params.Add("_pragma", "query_only(ON)")
	} else {
		params.Add("_pragma", "journal_mode(WAL)")
		params.Add("_pragma", "busy_timeout(5000)")
		params.Add("_pragma", "synchronous(FULL)")
		params.Add("_pragma", "foreign_keys(ON)")
	}
	u := url.URL{
		Scheme:   "file",
		Opaque:   slashPath,
		RawQuery: params.Encode(),
	}
	return u.String()
}

func verifyWriterPragmas(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	var journalMode string
	if err := conn.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		return fmt.Errorf("PRAGMA journal_mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("expected journal_mode=wal, got %q", journalMode)
	}

	var busyTimeout int
	if err := conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		return fmt.Errorf("PRAGMA busy_timeout: %w", err)
	}
	if busyTimeout < 5000 {
		return fmt.Errorf("expected busy_timeout>=5000, got %d", busyTimeout)
	}

	var synchronous int
	if err := conn.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous); err != nil {
		return fmt.Errorf("PRAGMA synchronous: %w", err)
	}
	if synchronous < 2 {
		return fmt.Errorf("expected synchronous>=2 (FULL), got %d", synchronous)
	}

	var foreignKeys int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		return fmt.Errorf("PRAGMA foreign_keys: %w", err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("expected foreign_keys=1, got %d", foreignKeys)
	}
	return nil
}

func verifyReaderPragmas(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	var queryOnly int
	if err := conn.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly); err != nil {
		return fmt.Errorf("PRAGMA query_only: %w", err)
	}
	if queryOnly != 1 {
		return fmt.Errorf("expected query_only=1, got %d", queryOnly)
	}

	var busyTimeout int
	if err := conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		return fmt.Errorf("PRAGMA busy_timeout: %w", err)
	}
	if busyTimeout < 5000 {
		return fmt.Errorf("expected busy_timeout>=5000, got %d", busyTimeout)
	}

	var foreignKeys int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		return fmt.Errorf("PRAGMA foreign_keys: %w", err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("expected foreign_keys=1, got %d", foreignKeys)
	}
	return nil
}

func (s *SQLiteStore) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin immediate: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	err = fn(conn)
	if err != nil {
		var commitErr commitAndReturnError
		if errors.As(err, &commitErr) {
			if _, cErr := conn.ExecContext(ctx, `COMMIT`); cErr != nil {
				return fmt.Errorf("commit immediate: %w", cErr)
			}
			committed = true
			return commitErr.err
		}
		return err
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit immediate: %w", err)
	}
	committed = true
	return nil
}

// Close closes both the reader and writer SQLite pools.
func (s *SQLiteStore) Close() error {
	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.writer != nil {
		if err := s.writer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Backup writes a consistent point-in-time snapshot to destPath using VACUUM INTO.
func (s *SQLiteStore) Backup(ctx context.Context, destPath string) error {
	if err := prepareBackupDest(destPath); err != nil {
		return err
	}
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("vacuum into %q: %w", destPath, err)
	}
	info, err := os.Stat(destPath)
	if err != nil {
		return fmt.Errorf("stat backup output %q: %w", destPath, err)
	}
	if info.Size() == 0 {
		return fmt.Errorf("backup output %q is empty", destPath)
	}
	return nil
}

func prepareBackupDest(destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("backup destination path must not be empty")
	}
	if _, err := os.Stat(destPath); err == nil {
		return fmt.Errorf("backup destination %q already exists", destPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check backup destination %q: %w", destPath, err)
	}
	parent := filepath.Dir(destPath)
	if parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o750); err != nil {
			return fmt.Errorf("create backup directory %q: %w", parent, err)
		}
	}
	return nil
}

// EnqueueDirectClaim atomically checks caps/cooldowns/queue-depth and inserts a queued direct claim (M1).
func (s *SQLiteStore) EnqueueDirectClaim(ctx context.Context, req DirectClaimParams) (Claim, error) {
	if req.ID == "" {
		id, err := randomHex(16)
		if err != nil {
			return Claim{}, err
		}
		req.ID = id
	}
	ipKeys := mergeKeys(req.IPKeys, req.ClaimIPKey)
	receiverKeys := mergeKeys(req.ReceiverKeys, req.ReceiverKey)
	prefixKeys := mergeKeys(req.PrefixKeys, req.ClaimIPPrefixKey)

	var out Claim
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := checkPendingQueueDepth(ctx, conn, req.MaxPendingClaims); err != nil {
			return err
		}
		used24h, err := queryUsed24hZat(ctx, conn, req.Now)
		if err != nil {
			return err
		}
		remainingCap := max(int64(0), req.DailyCapZat-used24h)
		if remainingCap < req.AmountZat {
			return ErrCapExhausted
		}
		if err := checkCooldown(ctx, conn, req.Now, req.CooldownSeconds, ipKeys, receiverKeys); err != nil {
			return err
		}
		if err := checkIPv6PrefixCap(ctx, conn, req.Now, req.IPv6PrefixDailyMax, prefixKeys); err != nil {
			return err
		}

		claim := Claim{
			ID:               req.ID,
			SessionID:        "",
			Address:          req.Address,
			ReceiverType:     req.ReceiverType,
			ReceiverKey:      req.ReceiverKey,
			ClaimIPKey:       req.ClaimIPKey,
			StartIPKey:       "",
			ClaimIPPrefixKey: req.ClaimIPPrefixKey,
			StartIPPrefixKey: "",
			AmountZat:        req.AmountZat,
			Status:           ClaimStatusQueued,
			CreatedAt:        req.Now,
			UpdatedAt:        req.Now,
		}
		if err := insertClaimAndEvent(ctx, conn, claim, "api", "direct claim queued"); err != nil {
			return err
		}
		out = claim
		return nil
	})
	if err != nil {
		return Claim{}, err
	}
	return out, nil
}

// GetClaim fetches a claim by ID via the read-only pool.
func (s *SQLiteStore) GetClaim(ctx context.Context, claimID string) (Claim, error) {
	row := s.reader.QueryRowContext(ctx, `SELECT `+claimSelectColumns+` FROM claims WHERE id = ?`, claimID)
	c, err := scanClaim(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Claim{}, ErrNotFound
	}
	if err != nil {
		return Claim{}, err
	}
	return c, nil
}

// GetStatsSnapshot reads rolling 24h cap usage and queue depths via the read-only pool.
func (s *SQLiteStore) GetStatsSnapshot(ctx context.Context, now int64, dailyCapZat int64) (StatsSnapshot, error) {
	windowStart := now - rollingWindowSeconds
	var snap StatsSnapshot
	snap.DailyCapZat = dailyCapZat

	err := s.reader.QueryRowContext(ctx, `
		SELECT
			COALESCE((SELECT SUM(amount_zat) FROM claims WHERE created_at >= ? AND status IN ('queued','sending','sent','manual_review')), 0),
			COALESCE((SELECT COUNT(*) FROM claims WHERE status = 'queued'), 0),
			COALESCE((SELECT COUNT(*) FROM claims WHERE status = 'sending'), 0)
	`, windowStart).Scan(&snap.Used24hZat, &snap.QueuedClaims, &snap.SendingClaims)
	if err != nil {
		return StatsSnapshot{}, err
	}

	snap.PendingClaims = snap.QueuedClaims + snap.SendingClaims
	snap.RemainingDailyCapZat = max(int64(0), dailyCapZat-snap.Used24hZat)
	return snap, nil
}

// GetMetricsSnapshot reads aggregated Prometheus metrics from the read-only SQLite pool.
func (s *SQLiteStore) GetMetricsSnapshot(ctx context.Context, now int64, dailyCapZat int64) (MetricsSnapshot, error) {
	windowStart := now - rollingWindowSeconds
	snap := MetricsSnapshot{
		ClaimsTotal:   make(map[string]int64, 5),
		Claims24h:     make(map[string]int64, 5),
		SessionsTotal: make(map[string]int64, 4),
		DailyCapZat:   dailyCapZat,
	}

	// Claims by status (all-time and rolling 24h).
	rows, err := s.reader.QueryContext(ctx, `
		SELECT status, COUNT(*), COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0)
		FROM claims
		GROUP BY status
	`, windowStart)
	if err != nil {
		return MetricsSnapshot{}, err
	}
	for rows.Next() {
		var status string
		var total, recent int64
		if err := rows.Scan(&status, &total, &recent); err != nil {
			_ = rows.Close()
			return MetricsSnapshot{}, err
		}
		snap.ClaimsTotal[status] = total
		snap.Claims24h[status] = recent
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return MetricsSnapshot{}, err
	}
	_ = rows.Close()

	// Dispensed amounts & distinct claimers.
	err = s.reader.QueryRowContext(ctx, `
		SELECT
			COALESCE((SELECT SUM(amount_zat) FROM claims WHERE created_at >= ? AND status IN ('queued','sending','sent','manual_review')), 0),
			COALESCE((SELECT SUM(amount_zat) FROM claims WHERE status = 'sent'), 0),
			COALESCE((SELECT COUNT(DISTINCT claim_ip_key) FROM claims WHERE created_at >= ? AND claim_ip_key != ''), 0)
	`, windowStart, windowStart).Scan(&snap.Dispensed24hZat, &snap.DispensedTotalZat, &snap.UniqueClaimers24h)
	if err != nil {
		return MetricsSnapshot{}, err
	}
	snap.RemainingCapZat = max(int64(0), dailyCapZat-snap.Dispensed24hZat)

	// Sessions by status.
	sRows, err := s.reader.QueryContext(ctx, `
		SELECT status, COUNT(*)
		FROM sessions
		GROUP BY status
	`)
	if err != nil {
		return MetricsSnapshot{}, err
	}
	for sRows.Next() {
		var status string
		var total int64
		if err := sRows.Scan(&status, &total); err != nil {
			_ = sRows.Close()
			return MetricsSnapshot{}, err
		}
		snap.SessionsTotal[status] = total
	}
	if err := sRows.Err(); err != nil {
		_ = sRows.Close()
		return MetricsSnapshot{}, err
	}
	_ = sRows.Close()

	// Active non-expired sessions, distinct miners 24h, and shares.
	err = s.reader.QueryRowContext(ctx, `
		SELECT
			COALESCE((SELECT COUNT(*) FROM sessions WHERE status = 'active' AND expires_at > ?), 0),
			COALESCE((SELECT COUNT(DISTINCT start_ip_key) FROM sessions WHERE created_at >= ? AND start_ip_key != ''), 0),
			COALESCE((SELECT COUNT(*) FROM shares), 0),
			COALESCE((SELECT COUNT(*) FROM shares WHERE created_at >= ?), 0)
	`, now, windowStart, windowStart).Scan(&snap.ActiveSessions, &snap.UniqueMiners24h, &snap.SharesTotal, &snap.Shares24h)
	if err != nil {
		return MetricsSnapshot{}, err
	}

	nodeSt, err := s.GetNodeStatus(ctx)
	if err != nil {
		return MetricsSnapshot{}, err
	}
	snap.Node = nodeSt

	return snap, nil
}

// GetNodeStatus returns the singleton node_status record via the read-only pool.
func (s *SQLiteStore) GetNodeStatus(ctx context.Context) (NodeStatus, error) {
	var st NodeStatus
	var syncedInt int
	err := s.reader.QueryRowContext(ctx, `
		SELECT chain_tip_height, wallet_synced_height, tip_time, synced,
		       spendable_zat, unconfirmed_zat, ready_note_count, last_error, updated_at
		FROM node_status WHERE id = 1
	`).Scan(
		&st.ChainTipHeight,
		&st.WalletSyncedHeight,
		&st.TipTime,
		&syncedInt,
		&st.SpendableZat,
		&st.UnconfirmedZat,
		&st.ReadyNoteCount,
		&st.LastError,
		&st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeStatus{}, nil
	}
	if err != nil {
		return NodeStatus{}, err
	}
	st.Synced = syncedInt != 0
	return st, nil
}

// UpsertNodeStatus inserts or updates the singleton node_status row inside BEGIN IMMEDIATE.
func (s *SQLiteStore) UpsertNodeStatus(ctx context.Context, st NodeStatus) error {
	syncedInt := 0
	if st.Synced {
		syncedInt = 1
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO node_status (
				id, chain_tip_height, wallet_synced_height, tip_time, synced,
				spendable_zat, unconfirmed_zat, ready_note_count, last_error, updated_at
			) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				chain_tip_height     = excluded.chain_tip_height,
				wallet_synced_height = excluded.wallet_synced_height,
				tip_time             = excluded.tip_time,
				synced               = excluded.synced,
				spendable_zat        = excluded.spendable_zat,
				unconfirmed_zat      = excluded.unconfirmed_zat,
				ready_note_count     = excluded.ready_note_count,
				last_error           = excluded.last_error,
				updated_at           = excluded.updated_at
		`,
			st.ChainTipHeight,
			st.WalletSyncedHeight,
			st.TipTime,
			syncedInt,
			st.SpendableZat,
			st.UnconfirmedZat,
			st.ReadyNoteCount,
			st.LastError,
			st.UpdatedAt,
		)
		return err
	})
}

// StartSession lazily expires past-grace sessions, enforces anti-conflict/cooldown/cap rules,
// and creates a new PoW session inside BEGIN IMMEDIATE.
func (s *SQLiteStore) StartSession(ctx context.Context, req StartSessionParams) (Session, error) {
	if req.ID == "" {
		id, err := randomHex(16)
		if err != nil {
			return Session{}, err
		}
		req.ID = id
	}
	if req.ChallengeHex == "" {
		ch, err := randomHex(32)
		if err != nil {
			return Session{}, err
		}
		req.ChallengeHex = ch
	}

	ipKeys := mergeKeys(req.IPKeys, req.StartIPKey)
	receiverKeys := mergeKeys(req.ReceiverKeys, req.ReceiverKey)
	prefixKeys := mergeKeys(req.PrefixKeys, req.StartIPPrefixKey)

	var out Session
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		// Lazily expire past-grace active sessions.
		if _, err := conn.ExecContext(ctx, `
			UPDATE sessions
			SET status = 'expired', updated_at = ?
			WHERE status = 'active' AND expires_at + ? < ?
		`, req.Now, req.GraceSeconds, req.Now); err != nil {
			return err
		}

		// Reject if an unexpired active session exists for any receiverKey.
		if len(receiverKeys) > 0 {
			var dummy int
			q := `SELECT 1 FROM sessions WHERE status = 'active' AND receiver_key IN (` + placeholders(len(receiverKeys)) + `) LIMIT 1`
			err := conn.QueryRowContext(ctx, q, toAny(receiverKeys)...).Scan(&dummy)
			if err == nil {
				return ErrSessionConflict
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}

			qClaim := `SELECT 1 FROM claims WHERE status IN ('queued','sending') AND receiver_key IN (` + placeholders(len(receiverKeys)) + `) LIMIT 1`
			err = conn.QueryRowContext(ctx, qClaim, toAny(receiverKeys)...).Scan(&dummy)
			if err == nil {
				return ErrSessionConflict
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}

		if err := checkPendingQueueDepth(ctx, conn, req.MaxPendingClaims); err != nil {
			return err
		}
		used24h, err := queryUsed24hZat(ctx, conn, req.Now)
		if err != nil {
			return err
		}
		remainingCap := max(int64(0), req.DailyCapZat-used24h)
		if remainingCap < req.MinPayoutZat {
			return ErrCapExhausted
		}
		if err := checkCooldown(ctx, conn, req.Now, req.CooldownSeconds, ipKeys, receiverKeys); err != nil {
			return err
		}
		if err := checkIPv6PrefixCap(ctx, conn, req.Now, req.IPv6PrefixDailyMax, prefixKeys); err != nil {
			return err
		}

		sess := Session{
			ID:               req.ID,
			TokenHash:        req.TokenHash,
			Address:          req.Address,
			ReceiverType:     req.ReceiverType,
			ReceiverKey:      req.ReceiverKey,
			StartIPKey:       req.StartIPKey,
			StartIPPrefixKey: req.StartIPPrefixKey,
			PoWAlgo:          req.PoWAlgo,
			ChallengeHex:     req.ChallengeHex,
			CurrentWork:      req.InitialWork,
			PrevWork:         0,
			PrevWorkUntil:    0,
			AcceptedShares:   0,
			AccumulatedZat:   0,
			MaxPayoutZat:     req.MaxPayoutZat,
			Status:           SessionStatusActive,
			ClaimID:          "",
			CreatedAt:        req.Now,
			ExpiresAt:        req.Now + req.SessionTTLSeconds,
			LastShareAt:      0,
			UpdatedAt:        req.Now,
		}

		_, err = conn.ExecContext(ctx, `
			INSERT INTO sessions (
				id, token_hash, address, receiver_type, receiver_key,
				start_ip_key, start_ip_prefix_key, pow_algo, challenge_hex,
				current_work, prev_work, prev_work_until, accepted_shares,
				accumulated_zat, max_payout_zat, status, claim_id,
				created_at, expires_at, last_share_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			sess.ID, sess.TokenHash, sess.Address, sess.ReceiverType, sess.ReceiverKey,
			sess.StartIPKey, sess.StartIPPrefixKey, sess.PoWAlgo, sess.ChallengeHex,
			int64(sess.CurrentWork), int64(sess.PrevWork), sess.PrevWorkUntil, sess.AcceptedShares,
			sess.AccumulatedZat, sess.MaxPayoutZat, sess.Status, sess.ClaimID,
			sess.CreatedAt, sess.ExpiresAt, sess.LastShareAt, sess.UpdatedAt,
		)
		if err != nil {
			return err
		}
		out = sess
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	return out, nil
}

// GetSession fetches a session by ID via the read-only pool.
func (s *SQLiteStore) GetSession(ctx context.Context, sessionID string) (Session, error) {
	row := s.reader.QueryRowContext(ctx, `SELECT `+sessionSelectColumns+` FROM sessions WHERE id = ?`, sessionID)
	sess, err := scanSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	return sess, nil
}

// HasShareChallenge checks via the read-only pool whether challengeHex has already been recorded for sessionID.
func (s *SQLiteStore) HasShareChallenge(ctx context.Context, sessionID, challengeHex string) (bool, error) {
	var dummy int
	err := s.reader.QueryRowContext(ctx, `SELECT 1 FROM shares WHERE session_id = ? AND challenge_hex = ? LIMIT 1`, sessionID, challengeHex).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// SubmitShare validates and persists a PoW share atomically inside BEGIN IMMEDIATE.
func (s *SQLiteStore) SubmitShare(ctx context.Context, req SubmitShareParams) (SubmitShareResult, error) {
	nextChallenge := req.NextChallengeHex
	if nextChallenge == "" {
		ch, err := randomHex(32)
		if err != nil {
			return SubmitShareResult{}, err
		}
		nextChallenge = ch
	}
	prevGrace := req.PrevWorkGraceSeconds
	if prevGrace <= 0 {
		prevGrace = defaultPrevWorkGraceSeconds
	}

	var out SubmitShareResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, `SELECT `+sessionSelectColumns+` FROM sessions WHERE id = ?`, req.SessionID)
		sess, err := scanSession(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		if !verifySessionToken(req.SessionToken, sess.TokenHash) {
			return ErrUnauthorized
		}

		if sess.Status != SessionStatusActive {
			if sess.Status == SessionStatusExpired {
				return ErrSessionExpired
			}
			return ErrSessionConflict
		}

		if req.Now > sess.ExpiresAt {
			if _, err := conn.ExecContext(ctx, `
				UPDATE sessions SET status = 'expired', updated_at = ?
				WHERE id = ? AND status = 'active'
			`, req.Now, sess.ID); err != nil {
				return err
			}
			return commitAndReturnError{err: ErrSessionExpired}
		}

		if req.MaxShares > 0 && int(sess.AcceptedShares) >= req.MaxShares {
			return ErrMaxPayoutReached
		}
		if sess.AccumulatedZat >= sess.MaxPayoutZat {
			return ErrMaxPayoutReached
		}

		if req.ChallengeHex != sess.ChallengeHex {
			var dummy int
			err := conn.QueryRowContext(ctx, `SELECT 1 FROM shares WHERE session_id = ? AND challenge_hex = ? LIMIT 1`, sess.ID, req.ChallengeHex).Scan(&dummy)
			if err == nil {
				return ErrReplayShare
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			return ErrInvalidChallenge
		}

		// Verify work matches CurrentWork OR (PrevWork >= 2 && now <= PrevWorkUntil).
		var acceptedWork uint64
		var usedPrevWork bool

		if req.VerifiedWork > 0 {
			switch {
			case req.VerifiedWork == sess.CurrentWork:
				acceptedWork = sess.CurrentWork
			case sess.PrevWork >= 2 && req.Now <= sess.PrevWorkUntil && req.VerifiedWork == sess.PrevWork:
				acceptedWork = sess.PrevWork
				usedPrevWork = true
			default:
				return ErrInvalidPoW
			}
		} else if req.VerifyShareFn != nil {
			if req.VerifyShareFn(req.ChallengeHex, req.NonceHex, sess.CurrentWork) {
				acceptedWork = sess.CurrentWork
			} else if sess.PrevWork >= 2 && req.Now <= sess.PrevWorkUntil && req.VerifyShareFn(req.ChallengeHex, req.NonceHex, sess.PrevWork) {
				acceptedWork = sess.PrevWork
				usedPrevWork = true
			} else {
				return ErrInvalidPoW
			}
		} else {
			return ErrInvalidPoW
		}

		newAcceptedShares := sess.AcceptedShares + 1
		shareIndex := sess.AcceptedShares
		reward := req.ShareRewardZat
		newAccumulated := min(sess.MaxPayoutZat, sess.AccumulatedZat+reward)

		used24h, err := queryUsed24hZat(ctx, conn, req.Now)
		if err != nil {
			return err
		}

		nextWork := sess.CurrentWork
		if req.NextWorkFn != nil {
			nextWork = req.NextWorkFn(used24h, int(newAcceptedShares))
			if nextWork < 2 {
				nextWork = 2
			}
		}

		prevWork := sess.PrevWork
		prevWorkUntil := sess.PrevWorkUntil
		if nextWork > sess.CurrentWork {
			prevWork = sess.CurrentWork
			prevWorkUntil = req.Now + prevGrace
		}

		newExpiresAt := req.Now + req.SessionTTLSeconds

		_, err = conn.ExecContext(ctx, `
			INSERT INTO shares (
				session_id, share_index, challenge_hex, nonce_hex, work, reward_zat, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?)
		`, sess.ID, shareIndex, req.ChallengeHex, req.NonceHex, int64(acceptedWork), reward, req.Now)
		if err != nil {
			if isUniqueConstraintErr(err, "shares.session_id") {
				return ErrReplayShare
			}
			return err
		}

		_, err = conn.ExecContext(ctx, `
			UPDATE sessions SET
				accepted_shares = ?,
				accumulated_zat = ?,
				challenge_hex = ?,
				current_work = ?,
				prev_work = ?,
				prev_work_until = ?,
				expires_at = ?,
				last_share_at = ?,
				updated_at = ?
			WHERE id = ? AND status = 'active'
		`,
			newAcceptedShares,
			newAccumulated,
			nextChallenge,
			int64(nextWork),
			int64(prevWork),
			prevWorkUntil,
			newExpiresAt,
			req.Now,
			req.Now,
			sess.ID,
		)
		if err != nil {
			return err
		}

		out = SubmitShareResult{
			Accepted:         true,
			AcceptedShares:   newAcceptedShares,
			AccumulatedZat:   newAccumulated,
			NextChallengeHex: nextChallenge,
			NextWork:         nextWork,
			MaxPayoutZat:     sess.MaxPayoutZat,
			ExpiresAt:        newExpiresAt,
			UsedPrevWork:     usedPrevWork,
		}
		return nil
	})
	if err != nil {
		return SubmitShareResult{}, err
	}
	return out, nil
}

// ClaimSession settles an active PoW session into a queued claim inside BEGIN IMMEDIATE.
func (s *SQLiteStore) ClaimSession(ctx context.Context, req ClaimSessionParams) (Claim, error) {
	if req.ClaimID == "" {
		id, err := randomHex(16)
		if err != nil {
			return Claim{}, err
		}
		req.ClaimID = id
	}

	var out Claim
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, `SELECT `+sessionSelectColumns+` FROM sessions WHERE id = ?`, req.SessionID)
		sess, err := scanSession(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		if !verifySessionToken(req.SessionToken, sess.TokenHash) {
			return ErrUnauthorized
		}

		if sess.Status != SessionStatusActive {
			if sess.Status == SessionStatusExpired {
				return ErrSessionExpired
			}
			return ErrSessionConflict
		}

		if req.Now > sess.ExpiresAt+req.GraceSeconds {
			if _, err := conn.ExecContext(ctx, `
				UPDATE sessions SET status = 'expired', updated_at = ?
				WHERE id = ? AND status = 'active'
			`, req.Now, sess.ID); err != nil {
				return err
			}
			return commitAndReturnError{err: ErrSessionExpired}
		}

		receiverKeys := mergeKeys(req.ReceiverKeys, sess.ReceiverKey)
		ipKeys := mergeKeys(req.IPKeys, req.ClaimIPKey)
		cooldownIPKeys := mergeKeys(ipKeys, sess.StartIPKey)
		prefixKeys := mergeKeys(req.PrefixKeys, req.ClaimIPPrefixKey, sess.StartIPPrefixKey)

		// Anti-griefing 1: another queued/sending claim exists for receiver_key.
		if len(receiverKeys) > 0 {
			var dummy int
			q := `SELECT 1 FROM claims WHERE status IN ('queued','sending') AND receiver_key IN (` + placeholders(len(receiverKeys)) + `) LIMIT 1`
			err := conn.QueryRowContext(ctx, q, toAny(receiverKeys)...).Scan(&dummy)
			if err == nil {
				return ErrSessionConflict
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}

		// Anti-griefing 2: cross-IP / CGNAT protection.
		if len(ipKeys) > 0 && !slices.Contains(ipKeys, sess.StartIPKey) {
			var dummy int
			args := make([]any, 0, 3+len(ipKeys))
			args = append(args, sess.ID, req.GraceSeconds, req.Now)
			for _, k := range ipKeys {
				args = append(args, k)
			}
			q := `SELECT 1 FROM sessions WHERE id != ? AND status = 'active' AND expires_at + ? >= ? AND start_ip_key IN (` + placeholders(len(ipKeys)) + `) LIMIT 1`
			err := conn.QueryRowContext(ctx, q, args...).Scan(&dummy)
			if err == nil {
				return ErrSessionConflict
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}

		if err := checkPendingQueueDepth(ctx, conn, req.MaxPendingClaims); err != nil {
			return err
		}

		used24h, err := queryUsed24hZat(ctx, conn, req.Now)
		if err != nil {
			return err
		}
		remainingCap := max(int64(0), req.DailyCapZat-used24h)
		if remainingCap < req.MinPayoutZat {
			return ErrCapExhausted
		}

		if err := checkCooldown(ctx, conn, req.Now, req.CooldownSeconds, cooldownIPKeys, receiverKeys); err != nil {
			return err
		}
		if err := checkIPv6PrefixCap(ctx, conn, req.Now, req.IPv6PrefixDailyMax, prefixKeys); err != nil {
			return err
		}

		if sess.AccumulatedZat < req.MinPayoutZat {
			return ErrBelowMinPayout
		}

		elapsed := max(int64(0), req.Now-sess.CreatedAt)
		timeAllowedZat := req.MaxClaimZat
		if req.MinMaxClaimSeconds > 0 && elapsed < req.MinMaxClaimSeconds {
			timeAllowedZat = mulDivInt64(req.MaxClaimZat, elapsed, req.MinMaxClaimSeconds)
		}

		payoutZat := min(sess.AccumulatedZat, timeAllowedZat, remainingCap)
		if payoutZat < req.MinPayoutZat {
			retryAfter := int64(1)
			if req.MinMaxClaimSeconds > 0 && req.MaxClaimZat > 0 && elapsed < req.MinMaxClaimSeconds {
				neededElapsed := ceilMulDivInt64(req.MinPayoutZat, req.MinMaxClaimSeconds, req.MaxClaimZat)
				if neededElapsed > elapsed {
					retryAfter = neededElapsed - elapsed
				}
			}
			return &RetryAfterError{
				Err:               ErrTimeFloorActive,
				RetryAfterSeconds: retryAfter,
			}
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE sessions SET status = 'claimed', claim_id = ?, updated_at = ?
			WHERE id = ? AND status = 'active'
		`, req.ClaimID, req.Now, sess.ID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrSessionConflict
		}

		claim := Claim{
			ID:               req.ClaimID,
			SessionID:        sess.ID,
			Address:          sess.Address,
			ReceiverType:     sess.ReceiverType,
			ReceiverKey:      sess.ReceiverKey,
			ClaimIPKey:       req.ClaimIPKey,
			StartIPKey:       sess.StartIPKey,
			ClaimIPPrefixKey: req.ClaimIPPrefixKey,
			StartIPPrefixKey: sess.StartIPPrefixKey,
			AmountZat:        payoutZat,
			Status:           ClaimStatusQueued,
			CreatedAt:        req.Now,
			UpdatedAt:        req.Now,
		}
		if err := insertClaimAndEvent(ctx, conn, claim, "api", "pow session claimed"); err != nil {
			return err
		}
		out = claim
		return nil
	})
	if err != nil {
		return Claim{}, err
	}
	return out, nil
}

// AcquireNextClaim atomically leases the oldest eligible queued claim for workerID.
// Returns (nil, nil) if no eligible queued claim is available, or (nil, ErrActiveSending)
// if another claim already holds status='sending'.
func (s *SQLiteStore) AcquireNextClaim(ctx context.Context, workerID string, leaseSeconds int64, now int64) (*Claim, error) {
	leaseToken, err := randomHex(16)
	if err != nil {
		return nil, err
	}

	var acquired *Claim
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var dummy int
		err := conn.QueryRowContext(ctx, `SELECT 1 FROM claims WHERE status = 'sending' LIMIT 1`).Scan(&dummy)
		if err == nil {
			return ErrActiveSending
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		row := conn.QueryRowContext(ctx, `
			SELECT `+claimSelectColumns+`
			FROM claims
			WHERE status = 'queued' AND next_attempt_at <= ?
			ORDER BY created_at ASC, id ASC
			LIMIT 1
		`, now)
		c, err := scanClaim(row)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		newEpoch := c.LeaseEpoch + 1
		leaseExpiresAt := now + leaseSeconds

		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'sending',
				lease_owner = ?,
				lease_token = ?,
				lease_epoch = ?,
				lease_expires_at = ?,
				updated_at = ?
			WHERE id = ? AND status = 'queued' AND lease_epoch = ?
		`, workerID, leaseToken, newEpoch, leaseExpiresAt, now, c.ID, c.LeaseEpoch)
		if err != nil {
			if isUniqueConstraintErr(err, "claims.status") {
				return ErrActiveSending
			}
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrActiveSending
		}

		if err := insertClaimEvent(ctx, conn, c.ID, ClaimStatusQueued, ClaimStatusSending, "worker:"+workerID, fmt.Sprintf("lease_epoch=%d", newEpoch), now); err != nil {
			return err
		}

		c.Status = ClaimStatusSending
		c.LeaseOwner = workerID
		c.LeaseToken = leaseToken
		c.LeaseEpoch = newEpoch
		c.LeaseExpiresAt = leaseExpiresAt
		c.UpdatedAt = now
		acquired = &c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return acquired, nil
}

// AcquireExpiredSending takes over a dangling sending claim (on startup when startup=true,
// or only if lease_expires_at <= now when startup=false) and increments lease_epoch.
func (s *SQLiteStore) AcquireExpiredSending(ctx context.Context, workerID string, leaseSeconds int64, now int64, startup bool) (*Claim, error) {
	leaseToken, err := randomHex(16)
	if err != nil {
		return nil, err
	}

	var acquired *Claim
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var row *sql.Row
		if startup {
			row = conn.QueryRowContext(ctx, `
				SELECT `+claimSelectColumns+`
				FROM claims
				WHERE status = 'sending'
				ORDER BY created_at ASC, id ASC
				LIMIT 1
			`)
		} else {
			row = conn.QueryRowContext(ctx, `
				SELECT `+claimSelectColumns+`
				FROM claims
				WHERE status = 'sending' AND lease_expires_at <= ?
				ORDER BY created_at ASC, id ASC
				LIMIT 1
			`, now)
		}

		c, err := scanClaim(row)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		newEpoch := c.LeaseEpoch + 1
		leaseExpiresAt := now + leaseSeconds

		var res sql.Result
		if startup {
			res, err = conn.ExecContext(ctx, `
				UPDATE claims SET
					lease_owner = ?,
					lease_token = ?,
					lease_epoch = ?,
					lease_expires_at = ?,
					updated_at = ?
				WHERE id = ? AND status = 'sending' AND lease_epoch = ?
			`, workerID, leaseToken, newEpoch, leaseExpiresAt, now, c.ID, c.LeaseEpoch)
		} else {
			res, err = conn.ExecContext(ctx, `
				UPDATE claims SET
					lease_owner = ?,
					lease_token = ?,
					lease_epoch = ?,
					lease_expires_at = ?,
					updated_at = ?
				WHERE id = ? AND status = 'sending' AND lease_epoch = ? AND lease_expires_at <= ?
			`, workerID, leaseToken, newEpoch, leaseExpiresAt, now, c.ID, c.LeaseEpoch, now)
		}
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrStaleLease
		}

		detail := fmt.Sprintf("lease_recovered epoch=%d startup=%t", newEpoch, startup)
		if err := insertClaimEvent(ctx, conn, c.ID, ClaimStatusSending, ClaimStatusSending, "worker:"+workerID, detail, now); err != nil {
			return err
		}

		c.LeaseOwner = workerID
		c.LeaseToken = leaseToken
		c.LeaseEpoch = newEpoch
		c.LeaseExpiresAt = leaseExpiresAt
		c.UpdatedAt = now
		acquired = &c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return acquired, nil
}

// ExtendLease renews lease_expires_at for the active fenced leaseholder.
func (s *SQLiteStore) ExtendLease(ctx context.Context, lease LeaseRef, leaseSeconds int64, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				lease_expires_at = ?,
				updated_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, now+leaseSeconds, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		return requireAffectedOrStale(res)
	})
}

// RecordOpID persists the wallet operation ID for the fenced leaseholder.
func (s *SQLiteStore) RecordOpID(ctx context.Context, lease LeaseRef, opid string, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				opid = ?,
				updated_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, opid, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		if err := requireAffectedOrStale(res); err != nil {
			return err
		}
		return insertClaimEvent(ctx, conn, lease.ClaimID, ClaimStatusSending, ClaimStatusSending, actorForLease(lease), "recorded opid: "+opid, now)
	})
}

// MarkSent transitions a leased sending claim to sent.
func (s *SQLiteStore) MarkSent(ctx context.Context, lease LeaseRef, txid string, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'sent',
				txid = ?,
				last_error = '',
				lease_owner = '',
				lease_token = '',
				lease_expires_at = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, txid, now, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		if err := requireAffectedOrStale(res); err != nil {
			return err
		}
		return insertClaimEvent(ctx, conn, lease.ClaimID, ClaimStatusSending, ClaimStatusSent, actorForLease(lease), "txid: "+txid, now)
	})
}

// RequeueClaim returns a leased sending claim to queued for retry.
func (s *SQLiteStore) RequeueClaim(ctx context.Context, lease LeaseRef, nextAttemptAt int64, incrementAttempt bool, reason string, now int64) error {
	attemptDelta := 0
	if incrementAttempt {
		attemptDelta = 1
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'queued',
				opid = '',
				next_attempt_at = ?,
				attempt_count = attempt_count + ?,
				last_error = ?,
				lease_owner = '',
				lease_token = '',
				lease_expires_at = 0,
				updated_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, nextAttemptAt, attemptDelta, reason, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		if err := requireAffectedOrStale(res); err != nil {
			return err
		}
		return insertClaimEvent(ctx, conn, lease.ClaimID, ClaimStatusSending, ClaimStatusQueued, actorForLease(lease), reason, now)
	})
}

// MarkFailed transitions a leased sending claim to failed.
func (s *SQLiteStore) MarkFailed(ctx context.Context, lease LeaseRef, reason string, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'failed',
				last_error = ?,
				lease_owner = '',
				lease_token = '',
				lease_expires_at = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, reason, now, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		if err := requireAffectedOrStale(res); err != nil {
			return err
		}
		return insertClaimEvent(ctx, conn, lease.ClaimID, ClaimStatusSending, ClaimStatusFailed, actorForLease(lease), reason, now)
	})
}

// MarkManualReview transitions a leased sending claim to manual_review, releasing idx_claims_one_sending.
func (s *SQLiteStore) MarkManualReview(ctx context.Context, lease LeaseRef, reason string, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'manual_review',
				last_error = ?,
				lease_owner = '',
				lease_token = '',
				lease_expires_at = 0,
				updated_at = ?
			WHERE id = ? AND status = 'sending' AND lease_token = ? AND lease_epoch = ?
		`, reason, now, lease.ClaimID, lease.LeaseToken, lease.LeaseEpoch)
		if err != nil {
			return err
		}
		if err := requireAffectedOrStale(res); err != nil {
			return err
		}
		return insertClaimEvent(ctx, conn, lease.ClaimID, ClaimStatusSending, ClaimStatusManualReview, actorForLease(lease), reason, now)
	})
}

// HasPendingOrSendingClaims reports whether any claim is currently queued or sending.
func (s *SQLiteStore) HasPendingOrSendingClaims(ctx context.Context) (bool, error) {
	var dummy int
	err := s.reader.QueryRowContext(ctx, `SELECT 1 FROM claims WHERE status IN ('queued','sending') LIMIT 1`).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ListClaims lists claims filtered by status ("", "all", or a specific status) ordered newest-first.
func (s *SQLiteStore) ListClaims(ctx context.Context, statusFilter string, limit int) ([]Claim, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if statusFilter == "" || statusFilter == "all" {
		rows, err = s.reader.QueryContext(ctx, `SELECT `+claimSelectColumns+` FROM claims ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	} else {
		rows, err = s.reader.QueryContext(ctx, `SELECT `+claimSelectColumns+` FROM claims WHERE status = ? ORDER BY created_at DESC, id DESC LIMIT ?`, statusFilter, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var claims []Claim
	for rows.Next() {
		c, err := scanClaim(rows)
		if err != nil {
			return nil, err
		}
		claims = append(claims, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return claims, nil
}

// ReconcileMarkSent transitions a manual_review or expired sending claim to sent
// inside BEGIN IMMEDIATE and appends a claim_events record with actor="cli:reconcile".
func (s *SQLiteStore) ReconcileMarkSent(ctx context.Context, claimID, txid, opid, note string, now int64) error {
	if strings.TrimSpace(txid) == "" {
		return errors.New("txid must not be empty")
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, `SELECT `+claimSelectColumns+` FROM claims WHERE id = ?`, claimID)
		c, err := scanClaim(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !canReconcile(c, now) {
			return ErrInvalidTransition
		}

		newOpID := c.OpID
		if opid != "" {
			newOpID = opid
		}
		_, err = conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'sent',
				txid = ?,
				opid = ?,
				last_error = '',
				lease_owner = '',
				lease_token = '',
				lease_epoch = lease_epoch + 1,
				lease_expires_at = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ?
		`, txid, newOpID, now, now, claimID)
		if err != nil {
			return err
		}

		detail := "txid: " + txid
		if note != "" {
			detail = detail + "; " + note
		}
		return insertClaimEvent(ctx, conn, claimID, c.Status, ClaimStatusSent, "cli:reconcile", detail, now)
	})
}

// ReconcileMarkFailed transitions a manual_review or expired sending claim to failed
// inside BEGIN IMMEDIATE and appends a claim_events record with actor="cli:reconcile".
func (s *SQLiteStore) ReconcileMarkFailed(ctx context.Context, claimID, reason, note string, now int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		row := conn.QueryRowContext(ctx, `SELECT `+claimSelectColumns+` FROM claims WHERE id = ?`, claimID)
		c, err := scanClaim(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !canReconcile(c, now) {
			return ErrInvalidTransition
		}

		_, err = conn.ExecContext(ctx, `
			UPDATE claims SET
				status = 'failed',
				last_error = ?,
				lease_owner = '',
				lease_token = '',
				lease_epoch = lease_epoch + 1,
				lease_expires_at = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ?
		`, reason, now, now, claimID)
		if err != nil {
			return err
		}

		detail := reason
		if note != "" {
			if detail != "" {
				detail = detail + "; " + note
			} else {
				detail = note
			}
		}
		return insertClaimEvent(ctx, conn, claimID, c.Status, ClaimStatusFailed, "cli:reconcile", detail, now)
	})
}

// GetClaimEvents returns all audit events for a claim ordered chronologically.
func (s *SQLiteStore) GetClaimEvents(ctx context.Context, claimID string) ([]ClaimEvent, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, claim_id, from_status, to_status, actor, detail, created_at
		FROM claim_events
		WHERE claim_id = ?
		ORDER BY id ASC
	`, claimID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []ClaimEvent
	for rows.Next() {
		var ev ClaimEvent
		if err := rows.Scan(&ev.ID, &ev.ClaimID, &ev.FromStatus, &ev.ToStatus, &ev.Actor, &ev.Detail, &ev.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func canReconcile(c Claim, now int64) bool {
	if c.Status == ClaimStatusManualReview {
		return true
	}
	if c.Status == ClaimStatusSending && c.LeaseExpiresAt <= now {
		return true
	}
	return false
}

func checkPendingQueueDepth(ctx context.Context, conn *sql.Conn, maxPending int64) error {
	if maxPending <= 0 {
		return nil
	}
	var count int64
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM claims WHERE status IN ('queued','sending')`).Scan(&count); err != nil {
		return err
	}
	if count >= maxPending {
		return ErrPendingQueueFull
	}
	return nil
}

func queryUsed24hZat(ctx context.Context, conn *sql.Conn, now int64) (int64, error) {
	windowStart := now - rollingWindowSeconds
	var used int64
	err := conn.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(amount_zat), 0)
		FROM claims
		WHERE created_at >= ? AND status IN ('queued','sending','sent','manual_review')
	`, windowStart).Scan(&used)
	return used, err
}

func checkCooldown(ctx context.Context, conn *sql.Conn, now, cooldownSeconds int64, ipKeys, receiverKeys []string) error {
	if cooldownSeconds <= 0 {
		return nil
	}
	var clauses []string
	args := []any{now - cooldownSeconds}

	if len(ipKeys) > 0 {
		ph := placeholders(len(ipKeys))
		clauses = append(clauses, "claim_ip_key IN ("+ph+")", "start_ip_key IN ("+ph+")")
		args = append(args, toAny(ipKeys)...)
		args = append(args, toAny(ipKeys)...)
	}
	if len(receiverKeys) > 0 {
		ph := placeholders(len(receiverKeys))
		clauses = append(clauses, "receiver_key IN ("+ph+")")
		args = append(args, toAny(receiverKeys)...)
	}
	if len(clauses) == 0 {
		return nil
	}

	query := `
		SELECT COALESCE(MAX(created_at), 0)
		FROM claims
		WHERE created_at >= ?
		  AND status IN ('queued','sending','sent','manual_review')
		  AND (` + strings.Join(clauses, " OR ") + `)
	`
	var maxCreated int64
	if err := conn.QueryRowContext(ctx, query, args...).Scan(&maxCreated); err != nil {
		return err
	}
	if maxCreated > 0 {
		retryAfter := max(int64(1), (maxCreated+cooldownSeconds)-now)
		return &RetryAfterError{
			Err:               ErrCooldownActive,
			RetryAfterSeconds: retryAfter,
		}
	}
	return nil
}

func checkIPv6PrefixCap(ctx context.Context, conn *sql.Conn, now, maxClaims int64, prefixKeys []string) error {
	if len(prefixKeys) == 0 || maxClaims <= 0 {
		return nil
	}
	ph := placeholders(len(prefixKeys))
	args := make([]any, 0, 1+2*len(prefixKeys))
	args = append(args, now-rollingWindowSeconds)
	args = append(args, toAny(prefixKeys)...)
	args = append(args, toAny(prefixKeys)...)

	query := `
		SELECT COUNT(*)
		FROM claims
		WHERE created_at >= ?
		  AND status IN ('queued','sending','sent','manual_review')
		  AND (claim_ip_prefix_key IN (` + ph + `) OR start_ip_prefix_key IN (` + ph + `))
	`
	var count int64
	if err := conn.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return err
	}
	if count >= maxClaims {
		return ErrIPv6PrefixCap
	}
	return nil
}

func insertClaimAndEvent(ctx context.Context, conn *sql.Conn, c Claim, actor, detail string) error {
	_, err := conn.ExecContext(ctx, `
		INSERT INTO claims (
			id, session_id, address, receiver_type, receiver_key,
			claim_ip_key, start_ip_key, claim_ip_prefix_key, start_ip_prefix_key,
			amount_zat, status, opid, txid, attempt_count, last_error, next_attempt_at,
			lease_owner, lease_token, lease_epoch, lease_expires_at,
			created_at, updated_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		c.ID, c.SessionID, c.Address, c.ReceiverType, c.ReceiverKey,
		c.ClaimIPKey, c.StartIPKey, c.ClaimIPPrefixKey, c.StartIPPrefixKey,
		c.AmountZat, c.Status, c.OpID, c.TxID, c.AttemptCount, c.LastError, c.NextAttemptAt,
		c.LeaseOwner, c.LeaseToken, c.LeaseEpoch, c.LeaseExpiresAt,
		c.CreatedAt, c.UpdatedAt, c.CompletedAt,
	)
	if err != nil {
		return err
	}
	return insertClaimEvent(ctx, conn, c.ID, "", c.Status, actor, detail, c.CreatedAt)
}

func insertClaimEvent(ctx context.Context, conn *sql.Conn, claimID, fromStatus, toStatus, actor, detail string, createdAt int64) error {
	_, err := conn.ExecContext(ctx, `
		INSERT INTO claim_events (claim_id, from_status, to_status, actor, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, claimID, fromStatus, toStatus, actor, detail, createdAt)
	return err
}

func requireAffectedOrStale(res sql.Result) error {
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrStaleLease
	}
	return nil
}

func verifySessionToken(rawToken, storedHash string) bool {
	if rawToken == "" || storedHash == "" {
		return false
	}
	computed := HashSessionToken(rawToken)
	if len(computed) != len(storedHash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}

func actorForLease(lease LeaseRef) string {
	if lease.LeaseOwner == "" {
		return "worker"
	}
	return "worker:" + lease.LeaseOwner
}

func isUniqueConstraintErr(err error, columnFragment string) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if !strings.Contains(msg, "UNIQUE constraint failed") {
		return false
	}
	if columnFragment == "" {
		return true
	}
	return strings.Contains(msg, columnFragment)
}

func mergeKeys(slice []string, extra ...string) []string {
	var out []string
	seen := make(map[string]struct{}, len(slice)+len(extra))
	for _, k := range slice {
		if k == "" {
			continue
		}
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	for _, k := range extra {
		if k == "" {
			continue
		}
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	return out
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func mulDivInt64(a, b, denom int64) int64 {
	num := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	q := new(big.Int).Div(num, big.NewInt(denom))
	return q.Int64()
}

func ceilMulDivInt64(a, b, denom int64) int64 {
	num := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	d := big.NewInt(denom)
	q, rem := new(big.Int).QuoRem(num, d, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q.Int64()
}

const claimSelectColumns = `
	id, session_id, address, receiver_type, receiver_key,
	claim_ip_key, start_ip_key, claim_ip_prefix_key, start_ip_prefix_key,
	amount_zat, status, opid, txid, attempt_count, last_error, next_attempt_at,
	lease_owner, lease_token, lease_epoch, lease_expires_at,
	created_at, updated_at, completed_at
`

const sessionSelectColumns = `
	id, token_hash, address, receiver_type, receiver_key,
	start_ip_key, start_ip_prefix_key, pow_algo, challenge_hex,
	current_work, prev_work, prev_work_until, accepted_shares,
	accumulated_zat, max_payout_zat, status, claim_id,
	created_at, expires_at, last_share_at, updated_at
`

type scanner interface {
	Scan(dest ...any) error
}

func scanClaim(s scanner) (Claim, error) {
	var c Claim
	err := s.Scan(
		&c.ID, &c.SessionID, &c.Address, &c.ReceiverType, &c.ReceiverKey,
		&c.ClaimIPKey, &c.StartIPKey, &c.ClaimIPPrefixKey, &c.StartIPPrefixKey,
		&c.AmountZat, &c.Status, &c.OpID, &c.TxID, &c.AttemptCount, &c.LastError, &c.NextAttemptAt,
		&c.LeaseOwner, &c.LeaseToken, &c.LeaseEpoch, &c.LeaseExpiresAt,
		&c.CreatedAt, &c.UpdatedAt, &c.CompletedAt,
	)
	return c, err
}

func scanSession(s scanner) (Session, error) {
	var sess Session
	var currentWork, prevWork int64
	err := s.Scan(
		&sess.ID, &sess.TokenHash, &sess.Address, &sess.ReceiverType, &sess.ReceiverKey,
		&sess.StartIPKey, &sess.StartIPPrefixKey, &sess.PoWAlgo, &sess.ChallengeHex,
		&currentWork, &prevWork, &sess.PrevWorkUntil, &sess.AcceptedShares,
		&sess.AccumulatedZat, &sess.MaxPayoutZat, &sess.Status, &sess.ClaimID,
		&sess.CreatedAt, &sess.ExpiresAt, &sess.LastShareAt, &sess.UpdatedAt,
	)
	if err != nil {
		return Session{}, err
	}
	if currentWork >= 0 {
		sess.CurrentWork = uint64(currentWork)
	}
	if prevWork >= 0 {
		sess.PrevWork = uint64(prevWork)
	}
	return sess, nil
}
