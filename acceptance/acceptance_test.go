package acceptance_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	testHMACKey    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var (
	faucetBinPath string
	repoRootDir   string
)

func TestMain(m *testing.M) {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd: %v\n", err)
		os.Exit(1)
	}
	repoRootDir = filepath.Clean(filepath.Join(wd, ".."))

	tmpDir, err := os.MkdirTemp("", "taz-faucet-acceptance-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdtemp: %v\n", err)
		os.Exit(1)
	}

	faucetBinPath = filepath.Join(tmpDir, "faucet")
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", faucetBinPath, "./cmd/faucet")
	buildCmd.Dir = repoRootDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build faucet binary: %v\n%s\n", err, string(out))
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func allocFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func makeTestTMAddress(seed byte) string {
	var payload [22]byte
	payload[0] = 0x1D
	payload[1] = 0x25
	for i := 2; i < 22; i++ {
		payload[i] = seed + byte(i)
	}
	first := sha256.Sum256(payload[:])
	second := sha256.Sum256(first[:])
	var full [26]byte
	copy(full[:22], payload[:])
	copy(full[22:], second[:4])

	var digits []byte
	for _, b := range full {
		carry := int(b)
		for j := 0; j < len(digits); j++ {
			carry += int(digits[j]) << 8
			digits[j] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var out strings.Builder
	for _, b := range full {
		if b != 0 {
			break
		}
		out.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(base58Alphabet[digits[i]])
	}
	return out.String()
}

type faucetProcess struct {
	cmd      *exec.Cmd
	stdout   bytes.Buffer
	stderr   bytes.Buffer
	done     chan struct{}
	exitErr  error
	stopOnce sync.Once
}

func startFaucetProcess(t *testing.T, args []string, env map[string]string) *faucetProcess {
	t.Helper()
	cmd := exec.Command(faucetBinPath, args...)
	cmd.Dir = t.TempDir()
	cmdEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	for k, v := range env {
		cmdEnv = append(cmdEnv, k+"="+v)
	}
	cmd.Env = cmdEnv

	proc := &faucetProcess{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	cmd.Stdout = &proc.stdout
	cmd.Stderr = &proc.stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s %v: %v", faucetBinPath, args, err)
	}

	go func() {
		proc.exitErr = cmd.Wait()
		close(proc.done)
	}()

	t.Cleanup(func() {
		proc.stop(t)
	})
	return proc
}

func (p *faucetProcess) stop(t *testing.T) {
	t.Helper()
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	p.stopOnce.Do(func() {
		select {
		case <-p.done:
			if t.Failed() && p.exitErr != nil {
				t.Logf("faucet exited (%v)\nstdout:\n%s\nstderr:\n%s", p.exitErr, p.stdout.String(), p.stderr.String())
			}
			return
		default:
		}

		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.done:
			if p.exitErr != nil && t.Failed() {
				t.Logf("faucet exited on SIGINT (%v)\nstdout:\n%s\nstderr:\n%s", p.exitErr, p.stdout.String(), p.stderr.String())
			}
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
			t.Logf("faucet killed after SIGINT timeout (%v)\nstdout:\n%s\nstderr:\n%s", p.exitErr, p.stdout.String(), p.stderr.String())
		}
	})
}

func runFaucetCLI(t *testing.T, env map[string]string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, faucetBinPath, args...)
	cmd.Dir = t.TempDir()
	cmdEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	for k, v := range env {
		cmdEnv = append(cmdEnv, k+"="+v)
	}
	cmd.Env = cmdEnv

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func doHTTP(t *testing.T, method, url string, headers map[string]string, body any) (int, http.Header, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			bodyReader = bytes.NewReader(v)
		case string:
			bodyReader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			bodyReader = bytes.NewReader(raw)
		}
	}

	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, url, err)
	}
	return resp.StatusCode, resp.Header, raw
}

func waitForStatus(t *testing.T, proc *faucetProcess, url string, headers map[string]string, wantStatus int) []byte {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	client := &http.Client{Timeout: 1 * time.Second}
	var lastErr string
	for time.Now().Before(deadline) {
		if proc != nil {
			select {
			case <-proc.done:
				t.Fatalf("process exited prematurely while waiting for %s (%v)\nstdout:\n%s\nstderr:\n%s",
					url, proc.exitErr, proc.stdout.String(), proc.stderr.String())
			default:
			}
		}
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == wantStatus {
				return raw
			}
			lastErr = fmt.Sprintf("status=%d body=%s", resp.StatusCode, string(raw))
		} else {
			lastErr = err.Error()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s -> %d (last: %s)", url, wantStatus, lastErr)
	return nil
}

func decodeErrorCode(t *testing.T, raw []byte) string {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode error envelope %q: %v", string(raw), err)
	}
	return env.Error.Code
}

func assertNoStoreHeaders(t *testing.T, h http.Header, endpoint string) {
	t.Helper()
	if cc := h.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("%s: Cache-Control = %q, want \"no-store\"", endpoint, cc)
	}
	if pc := h.Get("Pragma"); pc != "no-cache" {
		t.Fatalf("%s: Pragma = %q, want \"no-cache\"", endpoint, pc)
	}
}

func assertCSPHeaders(t *testing.T, h http.Header, endpoint string, expectWasmUnsafeEval bool) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		t.Fatalf("%s: missing Content-Security-Policy header", endpoint)
	}
	if !strings.Contains(csp, "worker-src 'self'") {
		t.Fatalf("%s: CSP missing worker-src 'self': %q", endpoint, csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("%s: CSP missing frame-ancestors 'none': %q", endpoint, csp)
	}
	if strings.Contains(csp, "blob:") {
		t.Fatalf("%s: CSP must not allow blob:: %q", endpoint, csp)
	}
	hasWasmUnsafeEval := strings.Contains(csp, "'wasm-unsafe-eval'")
	if expectWasmUnsafeEval && !hasWasmUnsafeEval {
		t.Fatalf("%s: expected 'wasm-unsafe-eval' in CSP: %q", endpoint, csp)
	}
	if !expectWasmUnsafeEval && hasWasmUnsafeEval {
		t.Fatalf("%s: unexpected 'wasm-unsafe-eval' in CSP: %q", endpoint, csp)
	}
	if xcto := h.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("%s: X-Content-Type-Options = %q, want nosniff", endpoint, xcto)
	}
}

func verifyEmbeddedAssetsAndCSP(t *testing.T, baseURL string, expectWasmUnsafeEval bool) {
	t.Helper()

	status, hdr, htmlBytes := doHTTP(t, http.MethodGet, baseURL+"/", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /: status=%d", status)
	}
	assertCSPHeaders(t, hdr, "/", expectWasmUnsafeEval)
	html := string(htmlBytes)
	if !strings.Contains(html, `<div id="root"></div>`) {
		t.Fatalf("GET /: unexpected HTML body: %q", html)
	}

	mainJSRe := regexp.MustCompile(`/assets/index-[A-Za-z0-9_-]+\.js`)
	mainJSPath := mainJSRe.FindString(html)
	if mainJSPath == "" {
		t.Fatalf("GET /: failed to locate /assets/index-*.js in HTML: %q", html)
	}

	status, hdr, mainJSBytes := doHTTP(t, http.MethodGet, baseURL+mainJSPath, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status=%d", mainJSPath, status)
	}
	assertCSPHeaders(t, hdr, mainJSPath, expectWasmUnsafeEval)
	mainJS := string(mainJSBytes)
	if strings.Contains(mainJS, "new Blob(") && strings.Contains(mainJS, "createObjectURL") {
		t.Fatalf("%s appears to contain inline blob worker construction", mainJSPath)
	}

	shaWorkerMatch := regexp.MustCompile(`sha256\.worker-[A-Za-z0-9_-]+\.js`).FindString(mainJS)
	argonWorkerMatch := regexp.MustCompile(`argon2id\.worker-[A-Za-z0-9_-]+\.js`).FindString(mainJS)
	if shaWorkerMatch == "" || argonWorkerMatch == "" {
		t.Fatalf("%s missing hashed worker asset references (sha256=%q, argon2id=%q)", mainJSPath, shaWorkerMatch, argonWorkerMatch)
	}

	assetChecks := []struct {
		path string
		ct   string
	}{
		{"/assets/" + shaWorkerMatch, "application/javascript"},
		{"/assets/" + argonWorkerMatch, "application/javascript"},
		{"/wasm_exec.js", "application/javascript"},
		{"/argon2id.wasm", "application/wasm"},
	}
	for _, ac := range assetChecks {
		st, h, body := doHTTP(t, http.MethodGet, baseURL+ac.path, nil, nil)
		if st != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s: status=%d len=%d", ac.path, st, len(body))
		}
		if ct := h.Get("Content-Type"); !strings.Contains(ct, ac.ct) {
			t.Fatalf("GET %s: Content-Type=%q want substring %q", ac.path, ct, ac.ct)
		}
		assertCSPHeaders(t, h, ac.path, expectWasmUnsafeEval)
	}
}

func solvePoWBlackBox(t *testing.T, algo, challengeHex string, work uint64) string {
	t.Helper()
	chBytes, err := hex.DecodeString(challengeHex)
	if err != nil || len(chBytes) != 32 {
		t.Fatalf("invalid challengeHex %q: %v", challengeHex, err)
	}
	twoTo256 := new(big.Int).Lsh(big.NewInt(1), 256)
	target := new(big.Int).Div(twoTo256, new(big.Int).SetUint64(work))

	var input [40]byte
	copy(input[:32], chBytes)

	for nonce := uint64(0); nonce < 1_000_000; nonce++ {
		binary.BigEndian.PutUint64(input[32:40], nonce)
		var digest []byte
		switch algo {
		case "sha256-v1":
			sum := sha256.Sum256(input[:])
			digest = sum[:]
		case "argon2id-v1":
			digest = argon2.IDKey(input[:], input[:16], 1, 16384, 1, 32)
		default:
			t.Fatalf("unsupported pow algo %q", algo)
		}
		if new(big.Int).SetBytes(digest).Cmp(target) < 0 {
			return strconv.FormatUint(nonce, 10)
		}
	}
	t.Fatalf("failed to solve %s PoW within 1M nonces for work=%d", algo, work)
	return ""
}

func waitForClaimStatus(t *testing.T, baseURL, claimID string, headers map[string]string, wantStatus string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, hdr, raw := doHTTP(t, http.MethodGet, baseURL+"/api/claim/"+claimID, headers, nil)
		if st == http.StatusOK {
			assertNoStoreHeaders(t, hdr, "/api/claim/"+claimID)
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatalf("decode claim status: %v", err)
			}
			gotStatus, _ := obj["status"].(string)
			if gotStatus == wantStatus {
				return obj
			}
			if wantStatus == "sent" && (gotStatus == "failed" || gotStatus == "manual_review") {
				t.Fatalf("claim %s entered unexpected terminal status %q: %s", claimID, gotStatus, string(raw))
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for claim %s to reach %q", claimID, wantStatus)
	return nil
}

func TestAcceptance_M1_SPA_Proxy_Claim_And_Backup(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "faucet.db")
	listenAddr := allocFreeAddr(t)
	baseURL := "http://" + listenAddr

	proc := startFaucetProcess(t, []string{"--mode=all"}, map[string]string{
		"LISTEN_ADDR":                  listenAddr,
		"DB_PATH":                      dbPath,
		"WALLET_DRIVER":                "mock",
		"MOCK_SEND_DELAY_MS":           "20",
		"POW_ENABLED":                  "false",
		"POW_ALGORITHM":                "sha256-v1",
		"TURNSTILE_DISABLED":           "true",
		"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
		"IP_HMAC_KEY":                  testHMACKey,
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	})

	waitForStatus(t, proc, baseURL+"/healthz", nil, http.StatusOK)
	waitForStatus(t, proc, baseURL+"/readyz", nil, http.StatusOK)

	// Verify Cache-Control: no-store on /healthz, /readyz, and /api/stats.
	for _, ep := range []string{"/healthz", "/readyz"} {
		st, hdr, _ := doHTTP(t, http.MethodGet, baseURL+ep, nil, nil)
		if st != http.StatusOK {
			t.Fatalf("GET %s: status=%d", ep, st)
		}
		assertNoStoreHeaders(t, hdr, ep)
	}

	// Verify embedded SPA + workers + WASM assets with strict CSP (no 'wasm-unsafe-eval').
	verifyEmbeddedAssetsAndCSP(t, baseURL, false)

	// Proxy header rejection checks (missing and malformed CF-Connecting-IP -> 400).
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"missing_cf_header", nil},
		{"malformed_cf_header", map[string]string{"CF-Connecting-IP": "not-an-ip"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, hdr, raw := doHTTP(t, http.MethodGet, baseURL+"/api/stats", tc.headers, nil)
			assertNoStoreHeaders(t, hdr, "/api/stats")
			if st != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d (%s)", st, string(raw))
			}
			if code := decodeErrorCode(t, raw); code != "invalid_client_ip" {
				t.Fatalf("error code = %q, want invalid_client_ip", code)
			}
		})
	}

	headers := map[string]string{"CF-Connecting-IP": "203.0.113.10"}

	// Verify /api/stats succeeds with Cache-Control: no-store.
	st, hdr, statsRaw := doHTTP(t, http.MethodGet, baseURL+"/api/stats", headers, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/stats: status=%d body=%s", st, string(statsRaw))
	}
	assertNoStoreHeaders(t, hdr, "/api/stats")

	// Verify /api/session/* returns 404 when POW_ENABLED=false.
	for _, ep := range []struct{ method, path string }{
		{http.MethodPost, "/api/session/start"},
		{http.MethodGet, "/api/session/abc"},
		{http.MethodPost, "/api/session/abc/share"},
	} {
		st, _, _ := doHTTP(t, ep.method, baseURL+ep.path, headers, map[string]string{})
		if st != http.StatusNotFound {
			t.Fatalf("%s %s with POW_ENABLED=false: got %d, want 404", ep.method, ep.path, st)
		}
	}

	// Submit M1 direct claim -> 202 -> transitions to sent via MockWallet.
	st, hdr, claimRaw := doHTTP(t, http.MethodPost, baseURL+"/api/claim", headers, map[string]string{
		"address": makeTestTMAddress(5),
	})
	if st != http.StatusAccepted {
		t.Fatalf("POST /api/claim: status=%d body=%s", st, string(claimRaw))
	}
	assertNoStoreHeaders(t, hdr, "/api/claim")

	var created struct {
		ClaimID   string `json:"claimId"`
		Status    string `json:"status"`
		AmountTaz string `json:"amountTaz"`
	}
	if err := json.Unmarshal(claimRaw, &created); err != nil {
		t.Fatalf("decode claim create: %v", err)
	}
	if created.ClaimID == "" || created.AmountTaz != "0.10000000" {
		t.Fatalf("unexpected claim create response: %+v", created)
	}

	finalClaim := waitForClaimStatus(t, baseURL, created.ClaimID, headers, "sent")
	if txid, _ := finalClaim["txid"].(string); txid == "" {
		t.Fatalf("expected non-empty txid in sent claim: %v", finalClaim)
	}

	// Verify `faucet healthcheck` CLI against live subprocess.
	hcOut, hcErr, err := runFaucetCLI(t, map[string]string{"LISTEN_ADDR": listenAddr}, "healthcheck")
	if err != nil {
		t.Fatalf("faucet healthcheck failed: %v (stdout=%q stderr=%q)", err, hcOut, hcErr)
	}

	// Verify `faucet backup --out` on the live running DB.
	backupPath := filepath.Join(tmpDir, "backups", "live-snapshot.db")
	bkOut, bkErr, err := runFaucetCLI(t, map[string]string{"DB_PATH": dbPath}, "backup", "--out", backupPath)
	if err != nil {
		t.Fatalf("faucet backup failed: %v (stdout=%q stderr=%q)", err, bkOut, bkErr)
	}
	info, err := os.Stat(backupPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("backup snapshot missing or empty: err=%v info=%v", err, info)
	}

	// Verify snapshot contains the live claim via `faucet reconcile list` against backupPath.
	recOut, recErr, err := runFaucetCLI(t, map[string]string{"DB_PATH": backupPath}, "reconcile", "list", "--status=sent")
	if err != nil {
		t.Fatalf("reconcile list on backup failed: %v (stderr=%q)", err, recErr)
	}
	var snapClaims []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		TxID   string `json:"txid"`
	}
	if err := json.Unmarshal([]byte(recOut), &snapClaims); err != nil {
		t.Fatalf("decode backup reconcile list: %v (%q)", err, recOut)
	}
	if len(snapClaims) != 1 || snapClaims[0].ID != created.ClaimID || snapClaims[0].Status != "sent" || snapClaims[0].TxID == "" {
		t.Fatalf("backup snapshot claim mismatch: %+v", snapClaims)
	}
}

func TestAcceptance_ProxyUntrusted_403(t *testing.T) {
	tmpDir := t.TempDir()
	listenAddr := allocFreeAddr(t)
	baseURL := "http://" + listenAddr

	proc := startFaucetProcess(t, []string{"--mode=all"}, map[string]string{
		"LISTEN_ADDR":          listenAddr,
		"DB_PATH":              filepath.Join(tmpDir, "faucet.db"),
		"WALLET_DRIVER":        "mock",
		"POW_ENABLED":          "false",
		"TURNSTILE_DISABLED":   "true",
		"TRUSTED_PROXY_HEADER": "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":  "10.255.255.0/24", // Excludes 127.0.0.1 loopback source.
		"IP_HMAC_KEY":          testHMACKey,
	})

	waitForStatus(t, proc, baseURL+"/healthz", nil, http.StatusOK)

	st, hdr, raw := doHTTP(t, http.MethodGet, baseURL+"/api/stats", map[string]string{
		"CF-Connecting-IP": "203.0.113.20",
	}, nil)
	assertNoStoreHeaders(t, hdr, "/api/stats")
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 proxy_untrusted from untrusted source IP, got %d (%s)", st, string(raw))
	}
	if code := decodeErrorCode(t, raw); code != "proxy_untrusted" {
		t.Fatalf("error code = %q, want proxy_untrusted", code)
	}
}

func TestAcceptance_M2_PoW_EndToEnd(t *testing.T) {
	algorithms := []struct {
		algo               string
		expectWasmUnsafe   bool
	}{
		{algo: "sha256-v1", expectWasmUnsafe: false},
		{algo: "argon2id-v1", expectWasmUnsafe: true},
	}

	for _, tc := range algorithms {
		t.Run(tc.algo, func(t *testing.T) {
			tmpDir := t.TempDir()
			listenAddr := allocFreeAddr(t)
			baseURL := "http://" + listenAddr

			proc := startFaucetProcess(t, []string{"--mode=all"}, map[string]string{
				"LISTEN_ADDR":                  listenAddr,
				"DB_PATH":                      filepath.Join(tmpDir, "faucet.db"),
				"WALLET_DRIVER":                "mock",
				"MOCK_SEND_DELAY_MS":           "15",
				"POW_ENABLED":                  "true",
				"POW_ALGORITHM":                tc.algo,
				"BASE_SHARE_WORK":              "2",
				"SHARE_REWARD_ZAT":             "125000",
				"MIN_PAYOUT_TAZ":               "0.0025",
				"MAX_CLAIM_TAZ":                "0.2",
				"MIN_MAX_CLAIM_SECONDS":        "0",
				"TURNSTILE_DISABLED":           "true",
				"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
				"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
				"IP_HMAC_KEY":                  testHMACKey,
				"WORKER_POLL_INTERVAL_SECONDS": "1",
			})

			waitForStatus(t, proc, baseURL+"/healthz", nil, http.StatusOK)
			waitForStatus(t, proc, baseURL+"/readyz", nil, http.StatusOK)

			// Verify embedded SPA + worker assets + strict CSP conditional on POW_ALGORITHM.
			verifyEmbeddedAssetsAndCSP(t, baseURL, tc.expectWasmUnsafe)

			headers := map[string]string{"CF-Connecting-IP": "203.0.113.50"}
			addr := makeTestTMAddress(42)

			// Sessionless POST /api/claim -> 403 pow_required.
			st, _, raw := doHTTP(t, http.MethodPost, baseURL+"/api/claim", headers, map[string]string{
				"address": addr,
			})
			if st != http.StatusForbidden || decodeErrorCode(t, raw) != "pow_required" {
				t.Fatalf("sessionless claim: status=%d body=%s, want 403 pow_required", st, string(raw))
			}

			// Start PoW session.
			st, hdr, startRaw := doHTTP(t, http.MethodPost, baseURL+"/api/session/start", headers, map[string]string{
				"address": addr,
			})
			if st != http.StatusCreated {
				t.Fatalf("POST /api/session/start: status=%d body=%s", st, string(startRaw))
			}
			assertNoStoreHeaders(t, hdr, "/api/session/start")

			var sess struct {
				SessionID    string `json:"sessionId"`
				SessionToken string `json:"sessionToken"`
				PoWAlgorithm string `json:"powAlgorithm"`
				ChallengeHex string `json:"challengeHex"`
				Work         uint64 `json:"work"`
			}
			if err := json.Unmarshal(startRaw, &sess); err != nil {
				t.Fatalf("decode session start: %v", err)
			}
			if sess.SessionID == "" || sess.SessionToken == "" || sess.PoWAlgorithm != tc.algo || sess.Work < 2 {
				t.Fatalf("unexpected session start response: %+v", sess)
			}

			// GET /api/session/:id auth checks and state retrieval.
			st, _, _ = doHTTP(t, http.MethodGet, baseURL+"/api/session/"+sess.SessionID, headers, nil)
			if st != http.StatusUnauthorized {
				t.Fatalf("GET /api/session/:id without token: got %d, want 401", st)
			}
			sessHeaders := map[string]string{
				"CF-Connecting-IP": "203.0.113.50",
				"X-Session-Token":  sess.SessionToken,
			}
			st, hdr, getSessRaw := doHTTP(t, http.MethodGet, baseURL+"/api/session/"+sess.SessionID, sessHeaders, nil)
			if st != http.StatusOK {
				t.Fatalf("GET /api/session/:id: status=%d body=%s", st, string(getSessRaw))
			}
			assertNoStoreHeaders(t, hdr, "/api/session/:id")

			// Solve and submit 2 shares (250,000 zat >= MIN_PAYOUT_TAZ).
			ch := sess.ChallengeHex
			work := sess.Work
			var firstNonce string
			for i := 0; i < 2; i++ {
				nonce := solvePoWBlackBox(t, tc.algo, ch, work)
				if i == 0 {
					firstNonce = nonce
				}
				st, hdr, shareRaw := doHTTP(t, http.MethodPost, baseURL+"/api/session/"+sess.SessionID+"/share", sessHeaders, map[string]string{
					"challengeHex": ch,
					"nonce":        nonce,
				})
				if st != http.StatusOK {
					t.Fatalf("share #%d (%s): status=%d body=%s", i+1, tc.algo, st, string(shareRaw))
				}
				assertNoStoreHeaders(t, hdr, "/api/session/:id/share")

				var shareResp struct {
					Accepted         bool   `json:"accepted"`
					AcceptedShares   int64  `json:"acceptedShares"`
					AccumulatedZat   int64  `json:"accumulatedZat"`
					NextChallengeHex string `json:"nextChallengeHex"`
					NextWork         uint64 `json:"nextWork"`
				}
				if err := json.Unmarshal(shareRaw, &shareResp); err != nil {
					t.Fatalf("decode share response: %v", err)
				}
				if !shareResp.Accepted || shareResp.AcceptedShares != int64(i+1) {
					t.Fatalf("unexpected share response: %+v", shareResp)
				}
				if i == 0 {
					// Verify share replay rejection -> 409 duplicate_share.
					repSt, _, repRaw := doHTTP(t, http.MethodPost, baseURL+"/api/session/"+sess.SessionID+"/share", sessHeaders, map[string]string{
						"challengeHex": ch,
						"nonce":        firstNonce,
					})
					if repSt != http.StatusConflict || decodeErrorCode(t, repRaw) != "duplicate_share" {
						t.Fatalf("replay share: status=%d body=%s, want 409 duplicate_share", repSt, string(repRaw))
					}
				}
				ch = shareResp.NextChallengeHex
				work = shareResp.NextWork
			}

			// Claim session -> 202 -> sent.
			st, _, claimRaw := doHTTP(t, http.MethodPost, baseURL+"/api/claim", sessHeaders, map[string]string{
				"sessionId": sess.SessionID,
			})
			if st != http.StatusAccepted {
				t.Fatalf("POST /api/claim (session): status=%d body=%s", st, string(claimRaw))
			}
			var created struct {
				ClaimID   string `json:"claimId"`
				AmountZat int64  `json:"amountZat"`
			}
			if err := json.Unmarshal(claimRaw, &created); err != nil {
				t.Fatalf("decode claim response: %v", err)
			}
			if created.ClaimID == "" || created.AmountZat != 250_000 {
				t.Fatalf("unexpected claim create response: %+v", created)
			}

			finalClaim := waitForClaimStatus(t, baseURL, created.ClaimID, headers, "sent")
			if txid, _ := finalClaim["txid"].(string); txid == "" {
				t.Fatalf("expected non-empty txid for PoW claim: %v", finalClaim)
			}
		})
	}
}

func TestAcceptance_Reconcile_CLI_RoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "faucet.db")
	listenAddr := allocFreeAddr(t)
	baseURL := "http://" + listenAddr

	// Inject post_opid_pre_persist fault so worker transitions claims into manual_review.
	proc := startFaucetProcess(t, []string{"--mode=all"}, map[string]string{
		"LISTEN_ADDR":                  listenAddr,
		"DB_PATH":                      dbPath,
		"WALLET_DRIVER":                "mock",
		"MOCK_SEND_DELAY_MS":           "10",
		"MOCK_FAULT_MODE":              "post_opid_pre_persist",
		"POW_ENABLED":                  "false",
		"TURNSTILE_DISABLED":           "true",
		"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
		"IP_HMAC_KEY":                  testHMACKey,
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	})

	waitForStatus(t, proc, baseURL+"/healthz", nil, http.StatusOK)
	waitForStatus(t, proc, baseURL+"/readyz", nil, http.StatusOK)

	submitM1 := func(ip, addr string) string {
		st, _, raw := doHTTP(t, http.MethodPost, baseURL+"/api/claim", map[string]string{"CF-Connecting-IP": ip}, map[string]string{
			"address": addr,
		})
		if st != http.StatusAccepted {
			t.Fatalf("POST /api/claim (%s): status=%d body=%s", ip, st, string(raw))
		}
		var res struct {
			ClaimID string `json:"claimId"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("decode claim id: %v", err)
		}
		waitForClaimStatus(t, baseURL, res.ClaimID, map[string]string{"CF-Connecting-IP": ip}, "manual_review")
		return res.ClaimID
	}

	c1 := submitM1("203.0.113.101", makeTestTMAddress(81))
	c2 := submitM1("203.0.113.102", makeTestTMAddress(82))

	// Stop server cleanly before running offline CLI reconciliation.
	proc.stop(t)

	env := map[string]string{"DB_PATH": dbPath}

	// 1. reconcile list
	out, errOut, err := runFaucetCLI(t, env, "reconcile", "list", "--status=manual_review")
	if err != nil {
		t.Fatalf("reconcile list: %v (stderr=%q)", err, errOut)
	}
	var listed []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("decode reconcile list: %v (%q)", err, out)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 manual_review claims, got %d: %+v", len(listed), listed)
	}

	// 2. reconcile mark-sent on c1
	out, errOut, err = runFaucetCLI(t, env, "reconcile", "mark-sent",
		"--id", c1, "--txid", "txid-reconciled-1", "--opid", "opid-reconciled-1", "--note", "verified on chain")
	if err != nil {
		t.Fatalf("reconcile mark-sent: %v (stderr=%q)", err, errOut)
	}
	var actRes struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		TxID   string `json:"txid"`
	}
	if err := json.Unmarshal([]byte(out), &actRes); err != nil {
		t.Fatalf("decode mark-sent: %v (%q)", err, out)
	}
	if !actRes.OK || actRes.Status != "sent" || actRes.TxID != "txid-reconciled-1" {
		t.Fatalf("unexpected mark-sent result: %+v", actRes)
	}

	// 3. reconcile mark-failed on c2
	out, errOut, err = runFaucetCLI(t, env, "reconcile", "mark-failed",
		"--id", c2, "--reason", "never broadcast", "--note", "checked zallet")
	if err != nil {
		t.Fatalf("reconcile mark-failed: %v (stderr=%q)", err, errOut)
	}
	actRes = struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		TxID   string `json:"txid"`
	}{}
	if err := json.Unmarshal([]byte(out), &actRes); err != nil {
		t.Fatalf("decode mark-failed: %v (%q)", err, out)
	}
	if !actRes.OK || actRes.Status != "failed" {
		t.Fatalf("unexpected mark-failed result: %+v", actRes)
	}

	// 4. Verify manual_review list is now empty, while sent and failed contain c1 and c2.
	out, _, err = runFaucetCLI(t, env, "reconcile", "list", "--status=manual_review")
	if err != nil {
		t.Fatalf("reconcile list after: %v", err)
	}
	listed = nil
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed) != 0 {
		t.Fatalf("expected 0 manual_review claims after reconcile, got %q (err=%v)", out, err)
	}

	out, _, err = runFaucetCLI(t, env, "reconcile", "list", "--status=sent")
	if err != nil {
		t.Fatalf("reconcile list sent: %v", err)
	}
	if !strings.Contains(out, c1) || !strings.Contains(out, "txid-reconciled-1") {
		t.Fatalf("expected sent list to contain %s and txid-reconciled-1: %s", c1, out)
	}

	out, _, err = runFaucetCLI(t, env, "reconcile", "list", "--status=failed")
	if err != nil {
		t.Fatalf("reconcile list failed: %v", err)
	}
	if !strings.Contains(out, c2) || !strings.Contains(out, "never broadcast") {
		t.Fatalf("expected failed list to contain %s and reason: %s", c2, out)
	}
}

func TestAcceptance_M3_SplitHost_API_And_Worker(t *testing.T) {
	tmpDir := t.TempDir()
	pubAddr := allocFreeAddr(t)
	intAddr := allocFreeAddr(t)
	pubURL := "http://" + pubAddr
	internalToken := "split-host-internal-auth-token-32chars!!"

	apiProc := startFaucetProcess(t, []string{"--mode=api"}, map[string]string{
		"LISTEN_ADDR":                  pubAddr,
		"INTERNAL_LISTEN_ADDR":         intAddr,
		"INTERNAL_AUTH_TOKEN":          internalToken,
		"DB_PATH":                      filepath.Join(tmpDir, "faucet.db"),
		"POW_ENABLED":                  "false",
		"TURNSTILE_DISABLED":           "true",
		"TRUSTED_PROXY_HEADER":         "CF-Connecting-IP",
		"TRUSTED_PROXY_CIDRS":          "127.0.0.1/32,::1/128",
		"IP_HMAC_KEY":                  testHMACKey,
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	})

	waitForStatus(t, apiProc, pubURL+"/healthz", nil, http.StatusOK)

	// Verify internal endpoint rejects missing Bearer token with 401.
	st, _, raw := doHTTP(t, http.MethodGet, "http://"+intAddr+"/internal/v1/node-status", nil, nil)
	if st != http.StatusUnauthorized || decodeErrorCode(t, raw) != "unauthorized" {
		t.Fatalf("internal endpoint without auth: status=%d body=%s, want 401 unauthorized", st, string(raw))
	}

	// Start remote worker subprocess (deliberately no DB_PATH or IP_HMAC_KEY).
	workerProc := startFaucetProcess(t, []string{"--mode=worker"}, map[string]string{
		"INTERNAL_LISTEN_ADDR":         intAddr,
		"INTERNAL_AUTH_TOKEN":          internalToken,
		"WALLET_DRIVER":                "mock",
		"MOCK_SEND_DELAY_MS":           "15",
		"WORKER_POLL_INTERVAL_SECONDS": "1",
	})

	// /readyz transitions to 200 once remote worker heartbeat syncs node_status.
	waitForStatus(t, workerProc, pubURL+"/readyz", nil, http.StatusOK)

	headers := map[string]string{"CF-Connecting-IP": "198.51.100.77"}
	st, _, claimRaw := doHTTP(t, http.MethodPost, pubURL+"/api/claim", headers, map[string]string{
		"address": makeTestTMAddress(99),
	})
	if st != http.StatusAccepted {
		t.Fatalf("POST /api/claim (split-host): status=%d body=%s", st, string(claimRaw))
	}
	var created struct {
		ClaimID string `json:"claimId"`
	}
	if err := json.Unmarshal(claimRaw, &created); err != nil {
		t.Fatalf("decode claim create: %v", err)
	}

	finalClaim := waitForClaimStatus(t, pubURL, created.ClaimID, headers, "sent")
	if txid, _ := finalClaim["txid"].(string); txid == "" {
		t.Fatalf("expected non-empty txid for split-host claim: %v", finalClaim)
	}
}
