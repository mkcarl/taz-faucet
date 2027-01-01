package config

import (
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseValidAllEnv() map[string]string {
	return map[string]string{
		"WALLET_DRIVER":      "mock",
		"IP_HMAC_KEY":        strings.Repeat("ab", 32),
		"TURNSTILE_DISABLED": "true",
	}
}

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestParseTAZToZatAndFormat(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		zat  int64
		norm string
	}{
		{"0", 0, "0.00000000"},
		{"0.0", 0, "0.00000000"},
		{"0.00000001", 1, "0.00000001"},
		{"0.00125", 125_000, "0.00125000"},
		{"0.1", 10_000_000, "0.10000000"},
		{"0.2", 20_000_000, "0.20000000"},
		{"0.3", 30_000_000, "0.30000000"},
		{"1", 100_000_000, "1.00000000"},
		{"1.23456789", 123_456_789, "1.23456789"},
		{"10.0", 1_000_000_000, "10.00000000"},
		{"19.99999999", 1_999_999_999, "19.99999999"},
		{"92233720368.54775807", math.MaxInt64, "92233720368.54775807"},
	}
	for _, tc := range valid {
		got, err := ParseTAZToZat(tc.in)
		if err != nil {
			t.Fatalf("ParseTAZToZat(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.zat {
			t.Fatalf("ParseTAZToZat(%q) = %d, want %d", tc.in, got, tc.zat)
		}
		if formatted := FormatZatAsTAZ(got); formatted != tc.norm {
			t.Fatalf("FormatZatAsTAZ(%d) = %q, want %q", got, formatted, tc.norm)
		}
	}

	if got := FormatZatAsTAZ(-1); got != "-0.00000001" {
		t.Fatalf("FormatZatAsTAZ(-1) = %q, want -0.00000001", got)
	}
	if got := FormatZatAsTAZ(math.MinInt64); got != "-92233720368.54775808" {
		t.Fatalf("FormatZatAsTAZ(MinInt64) = %q", got)
	}

	invalid := []string{
		"",
		" ",
		" 0.1",
		"0.1 ",
		".5",
		"1.",
		"1.2.3",
		"0.123456789",
		"-0.1",
		"+0.1",
		"1e5",
		"NaN",
		"Inf",
		"1_000",
		"abc",
		"92233720368.54775808",
		"92233720369",
		"99999999999999999999",
	}
	for _, s := range invalid {
		if _, err := ParseTAZToZat(s); err == nil {
			t.Errorf("ParseTAZToZat(%q) expected error, got nil", s)
		}
	}
}

func TestLoadAllDefaultsAndMemoHex(t *testing.T) {
	t.Parallel()

	env := baseValidAllEnv()
	cfg, err := LoadFromEnv(mapGetenv(env), nil)
	if err != nil {
		t.Fatalf("LoadFromEnv unexpected error: %v", err)
	}
	if cfg.AppMode != ModeAll {
		t.Fatalf("AppMode = %q, want %q", cfg.AppMode, ModeAll)
	}
	if cfg.FixedClaimZat != 10_000_000 || cfg.MaxClaimZat != 20_000_000 || cfg.MinPayoutZat != 1_000_000 {
		t.Fatalf("unexpected TAZ defaults: %+v", cfg)
	}
	if cfg.ShieldedMemo != "Sent by taz-faucet" {
		t.Fatalf("ShieldedMemo = %q", cfg.ShieldedMemo)
	}
	if cfg.ShieldedMemoHex != hex.EncodeToString([]byte("Sent by taz-faucet")) {
		t.Fatalf("ShieldedMemoHex = %q", cfg.ShieldedMemoHex)
	}
	if cfg.TrustedProxyHeader != "Cf-Connecting-Ip" {
		t.Fatalf("TrustedProxyHeader = %q", cfg.TrustedProxyHeader)
	}
	if len(cfg.TrustedProxyCIDRs) != 2 {
		t.Fatalf("TrustedProxyCIDRs len = %d, want 2", len(cfg.TrustedProxyCIDRs))
	}
}

func TestModeOverridesAndExemptions(t *testing.T) {
	t.Parallel()

	// --mode overrides APP_MODE.
	env := map[string]string{
		"APP_MODE":             "all",
		"WALLET_DRIVER":        "mock",
		"INTERNAL_LISTEN_ADDR": "127.0.0.1:9090",
		"INTERNAL_AUTH_TOKEN":  strings.Repeat("x", 32),
	}
	cfg, err := LoadFromEnv(mapGetenv(env), []string{"--mode=worker"})
	if err != nil {
		t.Fatalf("worker mode unexpected error: %v", err)
	}
	if cfg.AppMode != ModeWorker {
		t.Fatalf("AppMode = %q, want worker", cfg.AppMode)
	}
	if cfg.InternalListenAddr != "http://127.0.0.1:9090" {
		t.Fatalf("InternalListenAddr = %q, want http://127.0.0.1:9090", cfg.InternalListenAddr)
	}
	if len(cfg.IPHMACKey) != 0 {
		t.Fatalf("expected worker mode to exempt IP_HMAC_KEY")
	}

	// Worker mode with https URL preserves scheme and trims trailing slash.
	env["INTERNAL_LISTEN_ADDR"] = "https://api.internal:9443/"
	cfg, err = LoadFromEnv(mapGetenv(env), []string{"--mode", "worker"})
	if err != nil {
		t.Fatalf("worker https mode unexpected error: %v", err)
	}
	if cfg.InternalListenAddr != "https://api.internal:9443" {
		t.Fatalf("InternalListenAddr = %q", cfg.InternalListenAddr)
	}

	// API mode requires IP_HMAC_KEY, INTERNAL_*, LISTEN_ADDR, DB_PATH, but not RPC URLs.
	apiEnv := map[string]string{
		"LISTEN_ADDR":          "127.0.0.1:8080",
		"INTERNAL_LISTEN_ADDR": "127.0.0.1:9090",
		"INTERNAL_AUTH_TOKEN":  strings.Repeat("t", 32),
		"IP_HMAC_KEY":          strings.Repeat("cd", 32),
		"TURNSTILE_DISABLED":   "true",
	}
	cfg, err = LoadFromEnv(mapGetenv(apiEnv), []string{"--mode=api"})
	if err != nil {
		t.Fatalf("api mode unexpected error: %v", err)
	}
	if cfg.AppMode != ModeAPI {
		t.Fatalf("AppMode = %q, want api", cfg.AppMode)
	}

	// Invalid mode fails.
	if _, err := LoadFromEnv(mapGetenv(env), []string{"--mode=bad"}); err == nil {
		t.Fatal("expected error for invalid --mode")
	}
	if _, err := LoadFromEnv(mapGetenv(env), []string{"--mode="}); err == nil {
		t.Fatal("expected error for empty --mode")
	}
}

func TestLoadForBackupAndReconcile(t *testing.T) {
	t.Parallel()

	// Empty env succeeds with default DB_PATH (no IP_HMAC_KEY, no TURNSTILE_*, no INTERNAL_*).
	empty := mapGetenv(map[string]string{})
	bCfg, err := LoadForBackup(empty)
	if err != nil {
		t.Fatalf("LoadForBackup unexpected error: %v", err)
	}
	if bCfg.DBPath != "./data/faucet.db" {
		t.Fatalf("DBPath = %q", bCfg.DBPath)
	}

	rCfg, err := LoadForReconcile(mapGetenv(map[string]string{"DB_PATH": "/var/lib/faucet/main.db"}))
	if err != nil {
		t.Fatalf("LoadForReconcile unexpected error: %v", err)
	}
	if rCfg.DBPath != "/var/lib/faucet/main.db" {
		t.Fatalf("DBPath = %q", rCfg.DBPath)
	}

	if _, err := LoadForBackup(mapGetenv(map[string]string{"DB_PATH": "   "})); err == nil {
		t.Fatal("expected error for whitespace DB_PATH")
	}
}

func TestFileSecretResolution(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeSecret := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	hmacFile := writeSecret("hmac", strings.Repeat("aa", 32)+"\r\n")
	prevFile := writeSecret("prev", strings.Repeat("bb", 32)+"\n")
	turnstileFile := writeSecret("turnstile", "ts-secret-123\r\n")
	internalFile := writeSecret("internal", strings.Repeat("z", 32)+"\r\n")
	rpcPassFile := writeSecret("rpcpass", "rpc-pass-123\n")
	webhookFile := writeSecret("webhook", "https://hooks.example.com/abc\r\n")

	env := map[string]string{
		"APP_MODE":                  "api",
		"INTERNAL_LISTEN_ADDR":      "127.0.0.1:9090",
		"INTERNAL_AUTH_TOKEN_FILE":  internalFile,
		"IP_HMAC_KEY_FILE":          hmacFile,
		"IP_HMAC_PREV_KEY_FILE":     prevFile,
		"TURNSTILE_SITE_KEY":        "site-key",
		"TURNSTILE_SECRET_KEY_FILE": turnstileFile,
		"ZCASH_RPC_USER":            "rpcuser",
		"ZCASH_RPC_PASS_FILE":       rpcPassFile,
		"ALERT_WEBHOOK_URL_FILE":    webhookFile,
	}

	cfg, err := LoadFromEnv(mapGetenv(env), nil)
	if err != nil {
		t.Fatalf("LoadFromEnv with _FILE secrets failed: %v", err)
	}
	if len(cfg.IPHMACKey) != 32 || len(cfg.IPHMACPrevKey) != 32 {
		t.Fatalf("unexpected HMAC key lengths: %d, %d", len(cfg.IPHMACKey), len(cfg.IPHMACPrevKey))
	}
	if cfg.TurnstileSecretKey != "ts-secret-123" {
		t.Fatalf("TurnstileSecretKey = %q", cfg.TurnstileSecretKey)
	}
	if cfg.InternalAuthToken != strings.Repeat("z", 32) {
		t.Fatalf("InternalAuthToken = %q", cfg.InternalAuthToken)
	}
	if cfg.ZcashRPCPass != "rpc-pass-123" {
		t.Fatalf("ZcashRPCPass = %q", cfg.ZcashRPCPass)
	}
	if cfg.AlertWebhookURL != "https://hooks.example.com/abc" {
		t.Fatalf("AlertWebhookURL = %q", cfg.AlertWebhookURL)
	}

	// Ambiguous both K and K_FILE set must fail for every secret key.
	secretKeys := []struct {
		key  string
		file string
	}{
		{"IP_HMAC_KEY", hmacFile},
		{"IP_HMAC_PREV_KEY", prevFile},
		{"TURNSTILE_SECRET_KEY", turnstileFile},
		{"INTERNAL_AUTH_TOKEN", internalFile},
		{"ZCASH_RPC_PASS", rpcPassFile},
		{"ALERT_WEBHOOK_URL", webhookFile},
	}
	for _, sk := range secretKeys {
		badEnv := baseValidAllEnv()
		badEnv[sk.key] = "direct"
		badEnv[sk.key+"_FILE"] = sk.file
		if _, err := LoadFromEnv(mapGetenv(badEnv), nil); err == nil {
			t.Errorf("expected ambiguous secret error for %s and %s_FILE", sk.key, sk.key)
		}
	}

	// Unreadable file fails.
	badEnv := baseValidAllEnv()
	delete(badEnv, "IP_HMAC_KEY")
	badEnv["IP_HMAC_KEY_FILE"] = filepath.Join(dir, "does-not-exist")
	if _, err := LoadFromEnv(mapGetenv(badEnv), nil); err == nil {
		t.Fatal("expected error for missing secret file")
	}

	// Empty after trim fails.
	emptyFile := writeSecret("empty", "\r\n")
	badEnv["IP_HMAC_KEY_FILE"] = emptyFile
	if _, err := LoadFromEnv(mapGetenv(badEnv), nil); err == nil {
		t.Fatal("expected error for empty secret file")
	}
}

func TestValidationConstraints(t *testing.T) {
	t.Parallel()

	// Turnstile fail-closed.
	env := baseValidAllEnv()
	delete(env, "TURNSTILE_DISABLED")
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected failure when TURNSTILE_DISABLED unset and keys missing")
	}
	env["TURNSTILE_DISABLED"] = "yes"
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected failure for non-strict TURNSTILE_DISABLED=yes")
	}

	// Shielded memo UTF-8 and 512-byte limit.
	env = baseValidAllEnv()
	env["SHIELDED_MEMO"] = strings.Repeat("a", 512)
	if _, err := LoadFromEnv(mapGetenv(env), nil); err != nil {
		t.Fatalf("512-byte memo should pass: %v", err)
	}
	env["SHIELDED_MEMO"] = strings.Repeat("a", 513)
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("513-byte memo should fail")
	}
	env["SHIELDED_MEMO"] = string([]byte{0xff, 0xfe, 0xfd})
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("invalid UTF-8 memo should fail")
	}

	// Return address validator hook.
	env = baseValidAllEnv()
	env["RETURN_ADDRESS"] = "utest1bad"
	if _, err := LoadWithValidator(mapGetenv(env), nil, func(addr string) error {
		return errors.New("bad addr")
	}); err == nil {
		t.Fatal("expected error from addrValidator")
	}
	cfg, err := LoadFromEnv(mapGetenv(env), nil)
	if err != nil {
		t.Fatalf("LoadFromEnv without validator failed: %v", err)
	}
	if err := cfg.ValidateReturnAddress(func(addr string) error {
		if addr != "utest1bad" {
			t.Fatalf("unexpected addr %q", addr)
		}
		return errors.New("rejected")
	}); err == nil {
		t.Fatal("expected ValidateReturnAddress to fail")
	}

	// Short HMAC keys fail.
	env = baseValidAllEnv()
	env["IP_HMAC_KEY"] = strings.Repeat("ab", 31)
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected error for 31-byte IP_HMAC_KEY")
	}
	env = baseValidAllEnv()
	env["IP_HMAC_PREV_KEY"] = "not-hex"
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected error for non-hex IP_HMAC_PREV_KEY")
	}

	// RPC mode requires node + wallet URLs.
	env = baseValidAllEnv()
	env["WALLET_DRIVER"] = "rpc"
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected error when rpc URLs missing")
	}
	env["ZCASH_NODE_RPC_URL"] = "http://127.0.0.1:18232"
	env["ZCASH_WALLET_RPC_URL"] = "http://127.0.0.1:28232"
	if _, err := LoadFromEnv(mapGetenv(env), nil); err != nil {
		t.Fatalf("expected valid rpc config, got %v", err)
	}

	// Mismatched RPC user/pass fails.
	env["ZCASH_RPC_USER"] = "user"
	if _, err := LoadFromEnv(mapGetenv(env), nil); err == nil {
		t.Fatal("expected error when ZCASH_RPC_USER set without ZCASH_RPC_PASS")
	}

	// Zingo mode loads with defaults and without ZCASH_WALLET_RPC_URL.
	zEnv := baseValidAllEnv()
	zEnv["WALLET_DRIVER"] = "zingo"
	zCfg, err := LoadFromEnv(mapGetenv(zEnv), nil)
	if err != nil {
		t.Fatalf("expected valid zingo config, got %v", err)
	}
	if zCfg.ZingoCLIBin != "/usr/local/bin/zingo-cli" {
		t.Fatalf("ZingoCLIBin = %q", zCfg.ZingoCLIBin)
	}
	if zCfg.ZingoServerURL != "https://testnet.zec.rocks:443" {
		t.Fatalf("ZingoServerURL = %q", zCfg.ZingoServerURL)
	}
	if zCfg.ZingoDataDir != "/data/zingo" {
		t.Fatalf("ZingoDataDir = %q", zCfg.ZingoDataDir)
	}

	zEnv["ZINGO_SERVER_URL"] = "ftp://bad.example:443"
	if _, err := LoadFromEnv(mapGetenv(zEnv), nil); err == nil {
		t.Fatal("expected error for invalid ZINGO_SERVER_URL")
	}

	zEnv["ZINGO_SERVER_URL"] = "https://testnet.zec.rocks:443"
	zEnv["ZINGO_DATA_DIR"] = "   "
	if _, err := LoadFromEnv(mapGetenv(zEnv), nil); err == nil {
		t.Fatal("expected error for whitespace ZINGO_DATA_DIR")
	}

	zEnv["ZINGO_DATA_DIR"] = "/data/zingo"
	zEnv["ZINGO_CLI_BIN"] = "   "
	if _, err := LoadFromEnv(mapGetenv(zEnv), nil); err == nil {
		t.Fatal("expected error for whitespace ZINGO_CLI_BIN")
	}

	// Optional ZCASH_NODE_RPC_URL still works in zingo mode, and invalid URL fails.
	zEnv["ZINGO_CLI_BIN"] = "/usr/local/bin/zingo-cli"
	zEnv["ZCASH_NODE_RPC_URL"] = "http://zebra:18232"
	if _, err := LoadFromEnv(mapGetenv(zEnv), nil); err != nil {
		t.Fatalf("expected valid zingo config with optional ZCASH_NODE_RPC_URL, got %v", err)
	}
	zEnv["ZCASH_NODE_RPC_URL"] = "not-a-url"
	if _, err := LoadFromEnv(mapGetenv(zEnv), nil); err == nil {
		t.Fatal("expected error for invalid ZCASH_NODE_RPC_URL in zingo mode")
	}

	// Bad numeric bounds & webhook URL.
	badCases := []struct {
		key string
		val string
	}{
		{"BASE_SHARE_WORK", "1"},
		{"FIXED_CLAIM_TAZ", "0.5"},
		{"MIN_PAYOUT_TAZ", "0.5"},
		{"DAILY_CAP_TAZ", "0.05"},
		{"SESSION_TTL_SECONDS", "30"},
		{"WORKER_LEASE_SECONDS", "5"},
		{"AUTO_SPLIT_TARGET_NOTES", "2"},
		{"IPV6_48_DAILY_MAX_CLAIMS", "0"},
		{"MAX_PENDING_CLAIMS", "0"},
		{"ALERT_WEBHOOK_URL", "ftp://example.com/hook"},
		{"TRUSTED_PROXY_CIDRS", "not-a-cidr"},
		{"MOCK_FAULT_MODE", "unknown_fault"},
	}
	for _, bc := range badCases {
		e := baseValidAllEnv()
		e[bc.key] = bc.val
		if _, err := LoadFromEnv(mapGetenv(e), nil); err == nil {
			t.Errorf("expected error for %s=%q", bc.key, bc.val)
		}
	}
}
