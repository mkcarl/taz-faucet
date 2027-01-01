package config

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// ZatPerTAZ is the number of zatoshis in 1 TAZ (10^8).
	ZatPerTAZ int64 = 100_000_000

	ModeAll    = "all"
	ModeAPI    = "api"
	ModeWorker = "worker"

	WalletDriverRPC   = "rpc"
	WalletDriverZingo = "zingo"
	WalletDriverMock  = "mock"

	PoWAlgorithmSHA256   = "sha256-v1"
	PoWAlgorithmArgon2id = "argon2id-v1"
)

var validMockFaultModes = map[string]struct{}{
	"":                         {},
	"pre_send":                 {},
	"post_opid_pre_persist":    {},
	"post_success_pre_commit":  {},
	"post_commit_pre_opresult": {},
	"unconfirmed_change":       {},
	"insufficient_funds":       {},
	"node_unsynced":            {},
}

// Config holds the validated runtime configuration for taz-faucet.
type Config struct {
	AppMode            string
	ListenAddr         string
	MetricsListenAddr  string
	InternalListenAddr string
	InternalAuthToken  string
	DBPath             string

	WalletDriver       string
	ZcashNodeRPCURL    string
	ZcashRPCCookieFile string
	ZcashRPCUser       string
	ZcashRPCPass       string
	ZcashWalletRPCURL  string
	ZcashAccount       int64
	ZingoCLIBin        string
	ZingoServerURL     string
	ZingoDataDir       string
	ShieldedMemo       string
	ShieldedMemoHex    string
	ReturnAddress      string

	FixedClaimZat            int64
	PoWEnabled               bool
	PoWAlgorithm             string
	BaseShareWork            uint64
	ShareRewardZat           int64
	MaxClaimZat              int64
	MinPayoutZat             int64
	MinMaxClaimSeconds       int64
	SessionTTLSeconds        int64
	SessionClaimGraceSeconds int64
	ClaimCooldownSeconds     int64
	DailyCapZat              int64
	IPv6PrefixDailyMaxClaims int64
	MaxPendingClaims         int64

	MaxTipAgeMinutes          int64
	WorkerPollIntervalSeconds int64
	WorkerLeaseSeconds        int64
	AutoSplitNotes            bool
	AutoSplitMinNotes         int
	AutoSplitTargetNotes      int
	HotWalletLowAlertZat      int64
	AlertWebhookURL           string

	TrustedProxyHeader string
	TrustedProxyCIDRs  []netip.Prefix
	IPHMACKey          []byte
	IPHMACPrevKey      []byte
	TurnstileDisabled  bool
	TurnstileSiteKey   string
	TurnstileSecretKey string

	MockInitialBalanceZat int64
	MockUnconfirmedZat    int64
	MockReadyNotes        int
	MockSendDelayMS       int
	MockChainHeight       int64
	MockTipAgeSeconds     int64
	MockFaultMode         string
}

// Load reads configuration from process environment variables and CLI args.
func Load(args []string) (Config, error) {
	return LoadFromEnv(os.Getenv, args)
}

// LoadFromEnv reads configuration using the supplied getenv function and CLI args.
func LoadFromEnv(getenv func(string) string, args []string) (Config, error) {
	return LoadWithValidator(getenv, args, nil)
}

// LoadWithValidator reads configuration and optionally validates RETURN_ADDRESS using addrValidator.
func LoadWithValidator(getenv func(string) string, args []string, addrValidator func(string) error) (Config, error) {
	if getenv == nil {
		return Config{}, errors.New("getenv function must not be nil")
	}

	cliMode, hasCLIMode, err := parseModeArgs(args)
	if err != nil {
		return Config{}, err
	}

	mode := strings.TrimSpace(getenv("APP_MODE"))
	if mode == "" {
		mode = ModeAll
	}
	if hasCLIMode {
		mode = cliMode
	}
	if mode != ModeAll && mode != ModeAPI && mode != ModeWorker {
		return Config{}, fmt.Errorf("invalid APP_MODE %q: must be all, api, or worker", mode)
	}

	cfg := Config{
		AppMode: mode,
	}

	// Secret _FILE resolution.
	ipHMACKeyHex, err := resolveSecret(getenv, "IP_HMAC_KEY")
	if err != nil {
		return Config{}, err
	}
	ipHMACPrevKeyHex, err := resolveSecret(getenv, "IP_HMAC_PREV_KEY")
	if err != nil {
		return Config{}, err
	}
	turnstileSecret, err := resolveSecret(getenv, "TURNSTILE_SECRET_KEY")
	if err != nil {
		return Config{}, err
	}
	internalToken, err := resolveSecret(getenv, "INTERNAL_AUTH_TOKEN")
	if err != nil {
		return Config{}, err
	}
	rpcPass, err := resolveSecret(getenv, "ZCASH_RPC_PASS")
	if err != nil {
		return Config{}, err
	}
	alertWebhookURL, err := resolveSecret(getenv, "ALERT_WEBHOOK_URL")
	if err != nil {
		return Config{}, err
	}

	cfg.InternalAuthToken = internalToken
	cfg.ZcashRPCPass = rpcPass
	cfg.TurnstileSecretKey = turnstileSecret
	cfg.AlertWebhookURL = alertWebhookURL

	// Networking & database.
	cfg.ListenAddr = getOrDefault(getenv, "LISTEN_ADDR", "127.0.0.1:8080")
	if mode == ModeAll || mode == ModeAPI {
		if err := validateHostPort(cfg.ListenAddr, true); err != nil {
			return Config{}, fmt.Errorf("invalid LISTEN_ADDR %q: %w", cfg.ListenAddr, err)
		}
	}

	cfg.MetricsListenAddr = strings.TrimSpace(getenv("METRICS_LISTEN_ADDR"))
	if cfg.MetricsListenAddr != "" && (mode == ModeAll || mode == ModeAPI) {
		if err := validateHostPort(cfg.MetricsListenAddr, true); err != nil {
			return Config{}, fmt.Errorf("invalid METRICS_LISTEN_ADDR %q: %w", cfg.MetricsListenAddr, err)
		}
	}

	rawInternal := strings.TrimSpace(getenv("INTERNAL_LISTEN_ADDR"))
	switch mode {
	case ModeAPI:
		if rawInternal == "" {
			return Config{}, errors.New("INTERNAL_LISTEN_ADDR is required in api mode")
		}
		if err := validateHostPort(rawInternal, true); err != nil {
			return Config{}, fmt.Errorf("invalid INTERNAL_LISTEN_ADDR %q: %w", rawInternal, err)
		}
		cfg.InternalListenAddr = rawInternal
		if len(cfg.InternalAuthToken) < 32 {
			return Config{}, errors.New("INTERNAL_AUTH_TOKEN must be at least 32 characters in api mode")
		}
	case ModeWorker:
		if rawInternal == "" {
			return Config{}, errors.New("INTERNAL_LISTEN_ADDR is required in worker mode")
		}
		normalized, err := normalizeInternalBaseURL(rawInternal)
		if err != nil {
			return Config{}, fmt.Errorf("invalid INTERNAL_LISTEN_ADDR %q: %w", rawInternal, err)
		}
		cfg.InternalListenAddr = normalized
		if len(cfg.InternalAuthToken) < 32 {
			return Config{}, errors.New("INTERNAL_AUTH_TOKEN must be at least 32 characters in worker mode")
		}
	default:
		cfg.InternalListenAddr = rawInternal
	}

	cfg.DBPath = resolveDBPath(getenv)
	if mode == ModeAll || mode == ModeAPI {
		if cfg.DBPath == "" {
			return Config{}, errors.New("DB_PATH must not be empty")
		}
	}

	// Wallet & RPC settings.
	cfg.WalletDriver = getOrDefault(getenv, "WALLET_DRIVER", WalletDriverRPC)
	if mode == ModeAll || mode == ModeWorker {
		if cfg.WalletDriver != WalletDriverRPC && cfg.WalletDriver != WalletDriverZingo && cfg.WalletDriver != WalletDriverMock {
			return Config{}, fmt.Errorf("invalid WALLET_DRIVER %q: must be rpc, zingo, or mock", cfg.WalletDriver)
		}
	}

	cfg.ZcashNodeRPCURL = strings.TrimSpace(getenv("ZCASH_NODE_RPC_URL"))
	cfg.ZcashWalletRPCURL = strings.TrimSpace(getenv("ZCASH_WALLET_RPC_URL"))
	cfg.ZcashRPCCookieFile = strings.TrimSpace(getenv("ZCASH_RPC_COOKIE_FILE"))
	cfg.ZcashRPCUser = strings.TrimSpace(getenv("ZCASH_RPC_USER"))
	cfg.ZingoCLIBin = strings.TrimSpace(getOrDefault(getenv, "ZINGO_CLI_BIN", "/usr/local/bin/zingo-cli"))
	cfg.ZingoServerURL = strings.TrimSpace(getOrDefault(getenv, "ZINGO_SERVER_URL", "https://testnet.zec.rocks:443"))
	cfg.ZingoDataDir = strings.TrimSpace(getOrDefault(getenv, "ZINGO_DATA_DIR", "/data/zingo"))

	if (cfg.ZcashRPCUser != "") != (cfg.ZcashRPCPass != "") {
		return Config{}, errors.New("ZCASH_RPC_USER and ZCASH_RPC_PASS must both be set or both empty")
	}

	if (mode == ModeAll || mode == ModeWorker) && cfg.WalletDriver == WalletDriverRPC {
		if err := validateHTTPURL(cfg.ZcashNodeRPCURL, true); err != nil {
			return Config{}, fmt.Errorf("invalid ZCASH_NODE_RPC_URL: %w", err)
		}
		if err := validateHTTPURL(cfg.ZcashWalletRPCURL, true); err != nil {
			return Config{}, fmt.Errorf("invalid ZCASH_WALLET_RPC_URL: %w", err)
		}
	} else {
		if err := validateHTTPURL(cfg.ZcashNodeRPCURL, false); err != nil {
			return Config{}, fmt.Errorf("invalid ZCASH_NODE_RPC_URL: %w", err)
		}
		if err := validateHTTPURL(cfg.ZcashWalletRPCURL, false); err != nil {
			return Config{}, fmt.Errorf("invalid ZCASH_WALLET_RPC_URL: %w", err)
		}
	}

	if (mode == ModeAll || mode == ModeWorker) && cfg.WalletDriver == WalletDriverZingo {
		if cfg.ZingoCLIBin == "" {
			return Config{}, errors.New("ZINGO_CLI_BIN must not be empty when WALLET_DRIVER=zingo")
		}
		if cfg.ZingoDataDir == "" {
			return Config{}, errors.New("ZINGO_DATA_DIR must not be empty when WALLET_DRIVER=zingo")
		}
		if err := validateHTTPURL(cfg.ZingoServerURL, true); err != nil {
			return Config{}, fmt.Errorf("invalid ZINGO_SERVER_URL: %w", err)
		}
	} else if cfg.ZingoServerURL != "" {
		if err := validateHTTPURL(cfg.ZingoServerURL, false); err != nil {
			return Config{}, fmt.Errorf("invalid ZINGO_SERVER_URL: %w", err)
		}
	}

	cfg.ZcashAccount, err = parseInt64Default(getenv, "ZCASH_ACCOUNT", 0)
	if err != nil || cfg.ZcashAccount < 0 {
		return Config{}, fmt.Errorf("invalid ZCASH_ACCOUNT: must be an integer >= 0")
	}

	memo := getenv("SHIELDED_MEMO")
	if memo == "" {
		memo = "Sent by taz-faucet"
	}
	if !utf8.ValidString(memo) {
		return Config{}, errors.New("SHIELDED_MEMO must be valid UTF-8")
	}
	if len([]byte(memo)) > 512 {
		return Config{}, errors.New("SHIELDED_MEMO must not exceed 512 bytes")
	}
	cfg.ShieldedMemo = memo
	cfg.ShieldedMemoHex = hex.EncodeToString([]byte(memo))

	cfg.ReturnAddress = strings.TrimSpace(getenv("RETURN_ADDRESS"))
	if cfg.ReturnAddress != "" && addrValidator != nil {
		if err := addrValidator(cfg.ReturnAddress); err != nil {
			return Config{}, fmt.Errorf("invalid RETURN_ADDRESS: %w", err)
		}
	}

	// Payouts & PoW settings.
	cfg.MinPayoutZat, err = parseTAZDefault(getenv, "MIN_PAYOUT_TAZ", "0.01")
	if err != nil || cfg.MinPayoutZat <= 0 {
		return Config{}, fmt.Errorf("invalid MIN_PAYOUT_TAZ: %v", errOrMsg(err, "must be > 0"))
	}

	cfg.MaxClaimZat, err = parseTAZDefault(getenv, "MAX_CLAIM_TAZ", "0.2")
	if err != nil || cfg.MaxClaimZat <= 0 {
		return Config{}, fmt.Errorf("invalid MAX_CLAIM_TAZ: %v", errOrMsg(err, "must be > 0"))
	}
	if cfg.MaxClaimZat < cfg.MinPayoutZat {
		return Config{}, errors.New("MAX_CLAIM_TAZ must be >= MIN_PAYOUT_TAZ")
	}

	cfg.FixedClaimZat, err = parseTAZDefault(getenv, "FIXED_CLAIM_TAZ", "0.1")
	if err != nil || cfg.FixedClaimZat <= 0 {
		return Config{}, fmt.Errorf("invalid FIXED_CLAIM_TAZ: %v", errOrMsg(err, "must be > 0"))
	}
	if cfg.FixedClaimZat > cfg.MaxClaimZat {
		return Config{}, errors.New("FIXED_CLAIM_TAZ must be <= MAX_CLAIM_TAZ")
	}

	cfg.PoWEnabled, err = parseStrictBoolDefault(getenv, "POW_ENABLED", false)
	if err != nil {
		return Config{}, fmt.Errorf("invalid POW_ENABLED: %w", err)
	}

	cfg.PoWAlgorithm = getOrDefault(getenv, "POW_ALGORITHM", PoWAlgorithmSHA256)
	if cfg.PoWAlgorithm != PoWAlgorithmSHA256 && cfg.PoWAlgorithm != PoWAlgorithmArgon2id {
		return Config{}, fmt.Errorf("invalid POW_ALGORITHM %q: must be sha256-v1 or argon2id-v1", cfg.PoWAlgorithm)
	}

	cfg.BaseShareWork, err = parseUint64Default(getenv, "BASE_SHARE_WORK", 8000000)
	if err != nil || cfg.BaseShareWork < 2 {
		return Config{}, fmt.Errorf("invalid BASE_SHARE_WORK: %v", errOrMsg(err, "must be >= 2"))
	}

	cfg.ShareRewardZat, err = parseInt64Default(getenv, "SHARE_REWARD_ZAT", 125000)
	if err != nil || cfg.ShareRewardZat <= 0 || cfg.ShareRewardZat > cfg.MaxClaimZat {
		return Config{}, fmt.Errorf("invalid SHARE_REWARD_ZAT: %v", errOrMsg(err, "must be > 0 and <= MAX_CLAIM_TAZ"))
	}

	cfg.MinMaxClaimSeconds, err = parseInt64Default(getenv, "MIN_MAX_CLAIM_SECONDS", 90)
	if err != nil || cfg.MinMaxClaimSeconds < 0 {
		return Config{}, fmt.Errorf("invalid MIN_MAX_CLAIM_SECONDS: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.SessionTTLSeconds, err = parseInt64Default(getenv, "SESSION_TTL_SECONDS", 1800)
	if err != nil || cfg.SessionTTLSeconds < 60 {
		return Config{}, fmt.Errorf("invalid SESSION_TTL_SECONDS: %v", errOrMsg(err, "must be >= 60"))
	}

	cfg.SessionClaimGraceSeconds, err = parseInt64Default(getenv, "SESSION_CLAIM_GRACE_SECONDS", 120)
	if err != nil || cfg.SessionClaimGraceSeconds < 0 {
		return Config{}, fmt.Errorf("invalid SESSION_CLAIM_GRACE_SECONDS: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.ClaimCooldownSeconds, err = parseInt64Default(getenv, "CLAIM_COOLDOWN_SECONDS", 86400)
	if err != nil || cfg.ClaimCooldownSeconds <= 0 {
		return Config{}, fmt.Errorf("invalid CLAIM_COOLDOWN_SECONDS: %v", errOrMsg(err, "must be > 0"))
	}

	cfg.DailyCapZat, err = parseTAZDefault(getenv, "DAILY_CAP_TAZ", "10.0")
	if err != nil || cfg.DailyCapZat < cfg.MaxClaimZat {
		return Config{}, fmt.Errorf("invalid DAILY_CAP_TAZ: %v", errOrMsg(err, "must be >= MAX_CLAIM_TAZ"))
	}

	cfg.IPv6PrefixDailyMaxClaims, err = parseInt64Default(getenv, "IPV6_48_DAILY_MAX_CLAIMS", 10)
	if err != nil || cfg.IPv6PrefixDailyMaxClaims < 1 {
		return Config{}, fmt.Errorf("invalid IPV6_48_DAILY_MAX_CLAIMS: %v", errOrMsg(err, "must be >= 1"))
	}

	cfg.MaxPendingClaims, err = parseInt64Default(getenv, "MAX_PENDING_CLAIMS", 50)
	if err != nil || cfg.MaxPendingClaims < 1 {
		return Config{}, fmt.Errorf("invalid MAX_PENDING_CLAIMS: %v", errOrMsg(err, "must be >= 1"))
	}

	// Worker, heartbeat, note management & alerts.
	cfg.MaxTipAgeMinutes, err = parseInt64Default(getenv, "MAX_TIP_AGE_MINUTES", 30)
	if err != nil || cfg.MaxTipAgeMinutes < 1 {
		return Config{}, fmt.Errorf("invalid MAX_TIP_AGE_MINUTES: %v", errOrMsg(err, "must be >= 1"))
	}

	cfg.WorkerPollIntervalSeconds, err = parseInt64Default(getenv, "WORKER_POLL_INTERVAL_SECONDS", 15)
	if err != nil || cfg.WorkerPollIntervalSeconds < 1 {
		return Config{}, fmt.Errorf("invalid WORKER_POLL_INTERVAL_SECONDS: %v", errOrMsg(err, "must be >= 1"))
	}

	cfg.WorkerLeaseSeconds, err = parseInt64Default(getenv, "WORKER_LEASE_SECONDS", 60)
	if err != nil || cfg.WorkerLeaseSeconds < 10 {
		return Config{}, fmt.Errorf("invalid WORKER_LEASE_SECONDS: %v", errOrMsg(err, "must be >= 10"))
	}

	cfg.AutoSplitNotes, err = parseStrictBoolDefault(getenv, "AUTO_SPLIT_NOTES", false)
	if err != nil {
		return Config{}, fmt.Errorf("invalid AUTO_SPLIT_NOTES: %w", err)
	}

	cfg.AutoSplitMinNotes, err = parseIntDefault(getenv, "AUTO_SPLIT_MIN_NOTES", 5)
	if err != nil || cfg.AutoSplitMinNotes < 1 {
		return Config{}, fmt.Errorf("invalid AUTO_SPLIT_MIN_NOTES: %v", errOrMsg(err, "must be >= 1"))
	}

	cfg.AutoSplitTargetNotes, err = parseIntDefault(getenv, "AUTO_SPLIT_TARGET_NOTES", 10)
	if err != nil || cfg.AutoSplitTargetNotes < cfg.AutoSplitMinNotes {
		return Config{}, fmt.Errorf("invalid AUTO_SPLIT_TARGET_NOTES: %v", errOrMsg(err, "must be >= AUTO_SPLIT_MIN_NOTES"))
	}

	cfg.HotWalletLowAlertZat, err = parseTAZDefault(getenv, "HOT_WALLET_LOW_ALERT_TAZ", "1.0")
	if err != nil || cfg.HotWalletLowAlertZat < 0 {
		return Config{}, fmt.Errorf("invalid HOT_WALLET_LOW_ALERT_TAZ: %v", errOrMsg(err, "must be >= 0"))
	}

	if err := validateHTTPURL(cfg.AlertWebhookURL, false); err != nil {
		return Config{}, fmt.Errorf("invalid ALERT_WEBHOOK_URL: %w", err)
	}

	// Security, proxy, HMAC & Turnstile.
	rawHeader := getOrDefault(getenv, "TRUSTED_PROXY_HEADER", "CF-Connecting-IP")
	rawHeader = strings.TrimSpace(rawHeader)
	if mode == ModeAll || mode == ModeAPI {
		if rawHeader == "" {
			return Config{}, errors.New("TRUSTED_PROXY_HEADER must not be empty")
		}
	}
	if rawHeader != "" {
		cfg.TrustedProxyHeader = http.CanonicalHeaderKey(rawHeader)
	}

	rawCIDRs := getOrDefault(getenv, "TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
	if mode == ModeAll || mode == ModeAPI {
		prefixes, err := parseCIDRList(rawCIDRs)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS: %w", err)
		}
		cfg.TrustedProxyCIDRs = prefixes
	} else if strings.TrimSpace(rawCIDRs) != "" {
		prefixes, err := parseCIDRList(rawCIDRs)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS: %w", err)
		}
		cfg.TrustedProxyCIDRs = prefixes
	}

	if mode == ModeAll || mode == ModeAPI {
		keyBytes, err := decodeHMACKey(ipHMACKeyHex, true)
		if err != nil {
			return Config{}, fmt.Errorf("invalid IP_HMAC_KEY: %w", err)
		}
		cfg.IPHMACKey = keyBytes
	} else if ipHMACKeyHex != "" {
		keyBytes, err := decodeHMACKey(ipHMACKeyHex, false)
		if err != nil {
			return Config{}, fmt.Errorf("invalid IP_HMAC_KEY: %w", err)
		}
		cfg.IPHMACKey = keyBytes
	}

	if ipHMACPrevKeyHex != "" {
		prevBytes, err := decodeHMACKey(ipHMACPrevKeyHex, false)
		if err != nil {
			return Config{}, fmt.Errorf("invalid IP_HMAC_PREV_KEY: %w", err)
		}
		cfg.IPHMACPrevKey = prevBytes
	}

	cfg.TurnstileDisabled, err = parseStrictBoolDefault(getenv, "TURNSTILE_DISABLED", false)
	if err != nil {
		return Config{}, fmt.Errorf("invalid TURNSTILE_DISABLED: %w", err)
	}
	cfg.TurnstileSiteKey = strings.TrimSpace(getenv("TURNSTILE_SITE_KEY"))
	if (mode == ModeAll || mode == ModeAPI) && !cfg.TurnstileDisabled {
		if cfg.TurnstileSiteKey == "" {
			return Config{}, errors.New("TURNSTILE_SITE_KEY is required when TURNSTILE_DISABLED is false")
		}
		if cfg.TurnstileSecretKey == "" {
			return Config{}, errors.New("TURNSTILE_SECRET_KEY is required when TURNSTILE_DISABLED is false")
		}
	}

	// Mock wallet driver settings.
	cfg.MockInitialBalanceZat, err = parseTAZDefault(getenv, "MOCK_INITIAL_BALANCE_TAZ", "10.0")
	if err != nil || cfg.MockInitialBalanceZat < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_INITIAL_BALANCE_TAZ: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockUnconfirmedZat, err = parseTAZDefault(getenv, "MOCK_UNCONFIRMED_TAZ", "0")
	if err != nil || cfg.MockUnconfirmedZat < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_UNCONFIRMED_TAZ: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockReadyNotes, err = parseIntDefault(getenv, "MOCK_READY_NOTES", 10)
	if err != nil || cfg.MockReadyNotes < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_READY_NOTES: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockSendDelayMS, err = parseIntDefault(getenv, "MOCK_SEND_DELAY_MS", 50)
	if err != nil || cfg.MockSendDelayMS < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_SEND_DELAY_MS: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockChainHeight, err = parseInt64Default(getenv, "MOCK_CHAIN_HEIGHT", 3000000)
	if err != nil || cfg.MockChainHeight < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_CHAIN_HEIGHT: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockTipAgeSeconds, err = parseInt64Default(getenv, "MOCK_TIP_AGE_SECONDS", 5)
	if err != nil || cfg.MockTipAgeSeconds < 0 {
		return Config{}, fmt.Errorf("invalid MOCK_TIP_AGE_SECONDS: %v", errOrMsg(err, "must be >= 0"))
	}

	cfg.MockFaultMode = strings.TrimSpace(getenv("MOCK_FAULT_MODE"))
	if _, ok := validMockFaultModes[cfg.MockFaultMode]; !ok {
		return Config{}, fmt.Errorf("invalid MOCK_FAULT_MODE %q", cfg.MockFaultMode)
	}

	return cfg, nil
}

// LoadForBackup loads minimal configuration for `faucet backup` (only DB_PATH is required).
func LoadForBackup(getenv func(string) string) (Config, error) {
	return loadDBOnly(getenv)
}

// LoadForReconcile loads minimal configuration for `faucet reconcile` (only DB_PATH is required).
func LoadForReconcile(getenv func(string) string) (Config, error) {
	return loadDBOnly(getenv)
}

// LoadForHealthcheck loads minimal configuration for `faucet healthcheck` (only LISTEN_ADDR is required).
func LoadForHealthcheck(getenv func(string) string) (Config, error) {
	if getenv == nil {
		return Config{}, errors.New("getenv function must not be nil")
	}
	listenAddr := getOrDefault(getenv, "LISTEN_ADDR", "127.0.0.1:8080")
	if err := validateHostPort(listenAddr, true); err != nil {
		return Config{}, fmt.Errorf("invalid LISTEN_ADDR %q: %w", listenAddr, err)
	}
	return Config{ListenAddr: listenAddr}, nil
}

func loadDBOnly(getenv func(string) string) (Config, error) {
	if getenv == nil {
		return Config{}, errors.New("getenv function must not be nil")
	}
	dbPath := resolveDBPath(getenv)
	if dbPath == "" {
		return Config{}, errors.New("DB_PATH must not be empty")
	}
	return Config{DBPath: dbPath}, nil
}

// ValidateReturnAddress validates RETURN_ADDRESS using the supplied address validator when non-empty.
func (c Config) ValidateReturnAddress(validator func(string) error) error {
	if c.ReturnAddress == "" {
		return nil
	}
	if validator == nil {
		return errors.New("address validator must not be nil")
	}
	if err := validator(c.ReturnAddress); err != nil {
		return fmt.Errorf("invalid RETURN_ADDRESS: %w", err)
	}
	return nil
}

// EnsureDBDir creates the parent directory for DBPath with 0750 permissions if missing.
func (c Config) EnsureDBDir() error {
	if c.DBPath == "" {
		return errors.New("DB_PATH must not be empty")
	}
	dir := filepath.Dir(c.DBPath)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o750)
}

// ParseTAZToZat strictly parses a non-negative decimal TAZ string (up to 8 decimal places)
// into int64 zatoshis without using floating-point arithmetic.
func ParseTAZToZat(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty TAZ amount")
	}

	wholeStr, fracStr, hasDot := strings.Cut(s, ".")
	if wholeStr == "" {
		return 0, fmt.Errorf("invalid TAZ amount %q: missing integer part", s)
	}
	if hasDot {
		if fracStr == "" {
			return 0, fmt.Errorf("invalid TAZ amount %q: empty fractional part", s)
		}
		if len(fracStr) > 8 {
			return 0, fmt.Errorf("invalid TAZ amount %q: exceeds 8 decimal places", s)
		}
		if strings.ContainsRune(fracStr, '.') {
			return 0, fmt.Errorf("invalid TAZ amount %q: multiple decimal points", s)
		}
	}

	var whole int64
	for i := 0; i < len(wholeStr); i++ {
		c := wholeStr[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid TAZ amount %q: non-digit character", s)
		}
		d := int64(c - '0')
		if whole > (1<<63-1-d)/10 {
			return 0, fmt.Errorf("invalid TAZ amount %q: overflow", s)
		}
		whole = whole*10 + d
	}

	const maxWhole = (1<<63 - 1) / ZatPerTAZ
	if whole > maxWhole {
		return 0, fmt.Errorf("invalid TAZ amount %q: overflow", s)
	}

	var frac int64
	if hasDot {
		for i := 0; i < len(fracStr); i++ {
			c := fracStr[i]
			if c < '0' || c > '9' {
				return 0, fmt.Errorf("invalid TAZ amount %q: non-digit character", s)
			}
			frac = frac*10 + int64(c-'0')
		}
		for i := len(fracStr); i < 8; i++ {
			frac *= 10
		}
	}

	wholeZat := whole * ZatPerTAZ
	if wholeZat > (1<<63-1)-frac {
		return 0, fmt.Errorf("invalid TAZ amount %q: overflow", s)
	}
	return wholeZat + frac, nil
}

// FormatZatAsTAZ formats int64 zatoshis as an exact 8-decimal fixed-point TAZ string
// without using floating-point arithmetic.
func FormatZatAsTAZ(zat int64) string {
	sign := ""
	var mag uint64
	if zat < 0 {
		sign = "-"
		mag = uint64(^zat) + 1
	} else {
		mag = uint64(zat)
	}
	whole := mag / uint64(ZatPerTAZ)
	frac := mag % uint64(ZatPerTAZ)
	return fmt.Sprintf("%s%d.%08d", sign, whole, frac)
}

type modeFlagValue struct {
	set   bool
	value string
}

func (m *modeFlagValue) String() string { return m.value }

func (m *modeFlagValue) Set(v string) error {
	m.set = true
	m.value = v
	return nil
}

func parseModeArgs(args []string) (string, bool, error) {
	if len(args) == 0 {
		return "", false, nil
	}
	fs := flag.NewFlagSet("faucet", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var mv modeFlagValue
	fs.Var(&mv, "mode", "execution mode (all, api, worker)")
	if err := fs.Parse(args); err != nil {
		return "", false, err
	}
	if !mv.set {
		return "", false, nil
	}
	val := strings.TrimSpace(mv.value)
	if val != ModeAll && val != ModeAPI && val != ModeWorker {
		return "", false, fmt.Errorf("invalid --mode %q: must be all, api, or worker", mv.value)
	}
	return val, true, nil
}

func resolveSecret(getenv func(string) string, key string) (string, error) {
	direct := getenv(key)
	filePath := getenv(key + "_FILE")
	if direct != "" && filePath != "" {
		return "", fmt.Errorf("ambiguous secret: both %s and %s_FILE are set", key, key)
	}
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", key, err)
		}
		trimmed := strings.TrimRight(string(data), "\r\n")
		if trimmed == "" {
			return "", fmt.Errorf("%s_FILE is empty", key)
		}
		return trimmed, nil
	}
	return direct, nil
}

func resolveDBPath(getenv func(string) string) string {
	raw := getenv("DB_PATH")
	if raw == "" {
		return "./data/faucet.db"
	}
	return strings.TrimSpace(raw)
}

func getOrDefault(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

func parseTAZDefault(getenv func(string) string, key, def string) (int64, error) {
	raw := strings.TrimSpace(getOrDefault(getenv, key, def))
	return ParseTAZToZat(raw)
}

func parseIntDefault(getenv func(string) string, key string, def int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	return strconv.Atoi(raw)
}

func parseInt64Default(getenv func(string) string, key string, def int64) (int64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	return strconv.ParseInt(raw, 10, 64)
}

func parseUint64Default(getenv func(string) string, key string, def uint64) (uint64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	return strconv.ParseUint(raw, 10, 64)
}

func parseStrictBoolDefault(getenv func(string) string, key string, def bool) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("must be \"true\" or \"false\", got %q", raw)
	}
}

func validateHostPort(addr string, allowEmptyHost bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if !allowEmptyHost && strings.TrimSpace(host) == "" {
		return errors.New("host must not be empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func normalizeInternalBaseURL(raw string) (string, error) {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", err
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("unsupported scheme %q: must be http or https", u.Scheme)
		}
		if u.Host == "" || u.Hostname() == "" {
			return "", errors.New("missing host")
		}
		if p := u.Port(); p != "" {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return "", fmt.Errorf("invalid port %q", p)
			}
		}
		return strings.TrimRight(u.String(), "/"), nil
	}
	if err := validateHostPort(raw, false); err != nil {
		return "", err
	}
	return "http://" + raw, nil
}

func validateHTTPURL(raw string, required bool) error {
	if raw == "" {
		if required {
			return errors.New("must not be empty")
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("host must not be empty")
	}
	return nil
}

func parseCIDRList(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("must not be empty")
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			return nil, errors.New("empty CIDR entry")
		}
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

func decodeHMACKey(hexStr string, required bool) ([]byte, error) {
	trimmed := strings.TrimSpace(hexStr)
	if trimmed == "" {
		if required {
			return nil, errors.New("must not be empty")
		}
		return nil, nil
	}
	b, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %w", err)
	}
	if len(b) < 32 {
		return nil, fmt.Errorf("decoded key must be at least 32 bytes, got %d", len(b))
	}
	return b, nil
}

func errOrMsg(err error, msg string) string {
	if err != nil {
		return err.Error()
	}
	return msg
}
