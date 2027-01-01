package wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

const zingoOpPrefix = "zingo:"

// ZingoExecFunc runs a zingo-cli binary with args and returns its stdout, stderr, and error.
type ZingoExecFunc func(ctx context.Context, bin string, args []string) (stdout, stderr []byte, err error)

// ZingoOption configures a ZingoClient.
type ZingoOption func(*ZingoClient)

// WithZingoExec overrides the command execution function (for unit tests).
func WithZingoExec(fn ZingoExecFunc) ZingoOption {
	return func(c *ZingoClient) {
		if fn != nil {
			c.execFn = fn
		}
	}
}

// WithZingoClock overrides the Unix second clock (for unit tests).
func WithZingoClock(fn func() int64) ZingoOption {
	return func(c *ZingoClient) {
		if fn != nil {
			c.clock = fn
		}
	}
}

// WithZingoNodeRPC overrides the optional zebrad RPC client used for GetNodeStatus.
func WithZingoNodeRPC(nodeRPC *RPCClient) ZingoOption {
	return func(c *ZingoClient) {
		c.nodeRPC = nodeRPC
	}
}

// ZingoClient implements WalletClient by invoking zingo-cli against a lightwalletd server.
// All CLI invocations are serialized with mu because zingo-cli holds a lock on --data-dir.
type ZingoClient struct {
	bin       string
	serverURL string
	dataDir   string
	nodeRPC   *RPCClient
	execFn    ZingoExecFunc
	clock     func() int64

	mu    sync.Mutex
	opsMu sync.Mutex
	ops   map[string]OperationStatus
}

// NewZingoClient constructs a WalletClient backed by zingo-cli.
func NewZingoClient(cfg config.Config, opts ...ZingoOption) (*ZingoClient, error) {
	bin := strings.TrimSpace(cfg.ZingoCLIBin)
	if bin == "" {
		return nil, errors.New("ZINGO_CLI_BIN is required for zingo wallet driver")
	}
	serverURL := strings.TrimSpace(cfg.ZingoServerURL)
	if serverURL == "" {
		return nil, errors.New("ZINGO_SERVER_URL is required for zingo wallet driver")
	}
	dataDir := strings.TrimSpace(cfg.ZingoDataDir)
	if dataDir == "" {
		return nil, errors.New("ZINGO_DATA_DIR is required for zingo wallet driver")
	}

	c := &ZingoClient{
		bin:       bin,
		serverURL: serverURL,
		dataDir:   dataDir,
		execFn:    defaultZingoExec,
		clock:     func() int64 { return time.Now().Unix() },
		ops:       make(map[string]OperationStatus),
	}

	if strings.TrimSpace(cfg.ZcashNodeRPCURL) != "" {
		nodeCfg := cfg
		if strings.TrimSpace(nodeCfg.ZcashWalletRPCURL) == "" {
			nodeCfg.ZcashWalletRPCURL = nodeCfg.ZcashNodeRPCURL
		}
		nodeRPC, err := NewRPCClient(nodeCfg)
		if err != nil {
			return nil, fmt.Errorf("create optional node rpc client for zingo: %w", err)
		}
		c.nodeRPC = nodeRPC
	}

	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

func defaultZingoExec(ctx context.Context, bin string, args []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func (c *ZingoClient) baseArgs(syncFlag string, subcmd ...string) []string {
	args := make([]string, 0, 7+len(subcmd))
	args = append(args,
		"--chain", "testnet",
		"--server", c.serverURL,
		"--data-dir", c.dataDir,
		syncFlag,
	)
	args = append(args, subcmd...)
	return args
}

func (c *ZingoClient) runCLI(ctx context.Context, syncFlag string, subcmd ...string) ([]byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.execFn(ctx, c.bin, c.baseArgs(syncFlag, subcmd...))
}

func zingoErrDetail(stdout, stderr []byte, err error) string {
	s := strings.TrimSpace(string(stderr))
	if s == "" {
		s = strings.TrimSpace(string(stdout))
	}
	if s == "" && err != nil {
		return err.Error()
	}
	if err != nil {
		return fmt.Sprintf("%s (%v)", s, err)
	}
	return s
}

func (c *ZingoClient) ValidateAddress(ctx context.Context, addr string) (AddressValidationResult, error) {
	if _, err := zcash.ValidateTestnetAddress(addr); err != nil {
		return AddressValidationResult{
			Valid:   false,
			Address: addr,
		}, nil
	}

	stdout, stderr, err := c.runCLI(ctx, "--nosync", "parse_address", addr)
	if err != nil {
		if ctx.Err() != nil {
			return AddressValidationResult{}, ctx.Err()
		}
		return AddressValidationResult{
			Valid:   false,
			Address: addr,
		}, nil
	}

	var parsed struct {
		Status      string `json:"status"`
		ChainName   string `json:"chain_name"`
		AddressKind string `json:"address_kind"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &parsed); err != nil {
		return AddressValidationResult{}, fmt.Errorf("decode zingo parse_address (%s): %w", zingoErrDetail(stdout, stderr, err), err)
	}
	valid := parsed.Status == "success" && parsed.ChainName == "test"
	return AddressValidationResult{
		Valid:       valid,
		Address:     addr,
		AddressType: parsed.AddressKind,
	}, nil
}

func (c *ZingoClient) GetNodeStatus(ctx context.Context) (NodeChainInfo, error) {
	if c.nodeRPC != nil {
		return c.nodeRPC.GetNodeStatus(ctx)
	}

	stdout, stderr, err := c.runCLI(ctx, "--nosync", "info")
	if err != nil {
		return NodeChainInfo{}, fmt.Errorf("zingo info failed: %s", zingoErrDetail(stdout, stderr, err))
	}

	var info struct {
		ChainName         string `json:"chain_name"`
		LatestBlockHeight int64  `json:"latest_block_height"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &info); err != nil {
		return NodeChainInfo{}, fmt.Errorf("decode zingo info: %w", err)
	}
	if info.ChainName != "test" {
		return NodeChainInfo{}, fmt.Errorf("%w: got chain %q", ErrWrongNetwork, info.ChainName)
	}
	return NodeChainInfo{
		Chain:          info.ChainName,
		ChainTipHeight: info.LatestBlockHeight,
		TipTimeUnix:    c.clock(),
	}, nil
}

var unconfirmedBalanceRe = regexp.MustCompile(`^unconfirmed_(?:ironwood|orchard|sapling|transparent)_balance:\s*([0-9_]+)\s*$`)

func parseUnconfirmedBalanceText(raw []byte) (int64, error) {
	var total int64
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		m := unconfirmedBalanceRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		cleaned := strings.ReplaceAll(m[1], "_", "")
		v, err := strconv.ParseInt(cleaned, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse unconfirmed balance line %q: %w", line, err)
		}
		total += v
	}
	return total, nil
}

func parseZingoNotesReadyCount(raw []byte, minNoteZat int64) (ready int, parsedAny bool, err error) {
	var pools map[string]struct {
		NoteSummaries []map[string]any `json:"note_summaries"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &pools); err != nil {
		return 0, false, fmt.Errorf("decode zingo notes: %w", err)
	}

	threshold := DustThresholdZat
	if minNoteZat > threshold {
		threshold = minNoteZat
	}

	for _, pool := range pools {
		for _, note := range pool.NoteSummaries {
			val, ok := extractNoteZat(note)
			if !ok {
				continue
			}
			parsedAny = true
			if !isNoteSpendable(note) {
				continue
			}
			if val >= threshold {
				ready++
			}
		}
	}
	return ready, parsedAny, nil
}

func extractNoteZat(note map[string]any) (int64, bool) {
	for _, key := range []string{"value", "value_zat", "valueZat", "amount"} {
		raw, exists := note[key]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			return int64(v), true
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return n, true
			}
		case string:
			if n, err := strconv.ParseInt(strings.ReplaceAll(v, "_", ""), 10, 64); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func isNoteSpendable(note map[string]any) bool {
	if spendable, ok := note["spendable"].(bool); ok {
		return spendable
	}
	if spent, ok := note["spent"].(bool); ok && spent {
		return false
	}
	if spendStatus, ok := note["spend_status"].(string); ok {
		if !strings.EqualFold(strings.TrimSpace(spendStatus), "unspent") {
			return false
		}
	}
	if status, ok := note["status"].(string); ok {
		lower := strings.ToLower(strings.TrimSpace(status))
		if strings.Contains(lower, "unconfirmed") ||
			strings.Contains(lower, "pending") ||
			strings.Contains(lower, "mempool") ||
			lower == "spent" ||
			lower == "locked" {
			return false
		}
	}
	if rawConfs, ok := note["confirmations"]; ok {
		switch v := rawConfs.(type) {
		case float64:
			if v < 1 {
				return false
			}
		case json.Number:
			if n, err := v.Int64(); err == nil && n < 1 {
				return false
			}
		}
	}
	return true
}

func (c *ZingoClient) GetWalletStatus(ctx context.Context, minNoteZat int64) (WalletBalanceInfo, error) {
	// Serialize all four reads under a single lock hold so they share one wallet lock session.
	c.mu.Lock()
	defer c.mu.Unlock()

	spOut, spErrOut, err := c.execFn(ctx, c.bin, c.baseArgs("--waitsync", "spendable_balance"))
	if err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("zingo spendable_balance failed: %s", zingoErrDetail(spOut, spErrOut, err))
	}
	var sp struct {
		SpendableBalance int64 `json:"spendable_balance"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(spOut), &sp); err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("decode zingo spendable_balance: %w", err)
	}

	hOut, hErrOut, err := c.execFn(ctx, c.bin, c.baseArgs("--nosync", "height"))
	if err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("zingo height failed: %s", zingoErrDetail(hOut, hErrOut, err))
	}
	var h struct {
		Height int64 `json:"height"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(hOut), &h); err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("decode zingo height: %w", err)
	}

	nOut, nErrOut, err := c.execFn(ctx, c.bin, c.baseArgs("--nosync", "notes"))
	if err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("zingo notes failed: %s", zingoErrDetail(nOut, nErrOut, err))
	}
	readyNotes, parsedAny, err := parseZingoNotesReadyCount(nOut, minNoteZat)
	if err != nil {
		return WalletBalanceInfo{}, err
	}
	if !parsedAny && sp.SpendableBalance >= max(DustThresholdZat, minNoteZat) {
		readyNotes = 1
	}

	bOut, bErrOut, err := c.execFn(ctx, c.bin, c.baseArgs("--nosync", "balance"))
	if err != nil {
		return WalletBalanceInfo{}, fmt.Errorf("zingo balance failed: %s", zingoErrDetail(bOut, bErrOut, err))
	}
	unconfirmedZat, err := parseUnconfirmedBalanceText(bOut)
	if err != nil {
		return WalletBalanceInfo{}, err
	}

	return WalletBalanceInfo{
		SyncedHeight:   h.Height,
		SpendableZat:   sp.SpendableBalance,
		UnconfirmedZat: unconfirmedZat,
		ReadyNoteCount: readyNotes,
	}, nil
}

func (c *ZingoClient) SendClaim(ctx context.Context, req SendClaimRequest) (string, error) {
	if req.AmountZat <= 0 {
		return "", fmt.Errorf("%w: claim amount must be positive", ErrPermanentRejection)
	}

	subcmd := []string{"quicksend", req.Address, strconv.FormatInt(req.AmountZat, 10)}
	if (req.ReceiverType == zcash.ReceiverOrchard || req.ReceiverType == zcash.ReceiverSapling) && req.MemoHex != "" {
		memoBytes, err := hex.DecodeString(req.MemoHex)
		if err != nil {
			return "", fmt.Errorf("%w: invalid hex memo: %v", ErrPermanentRejection, err)
		}
		if !utf8.Valid(memoBytes) {
			return "", fmt.Errorf("%w: memo is not valid UTF-8", ErrPermanentRejection)
		}
		subcmd = append(subcmd, string(memoBytes))
	}

	return c.execQuickSend(ctx, subcmd...)
}

func (c *ZingoClient) SplitNotes(ctx context.Context, noteAmountZat int64, count int) (string, error) {
	if noteAmountZat <= 0 || count < 2 {
		return "", fmt.Errorf("%w: invalid split parameters amount=%d count=%d", ErrPermanentRejection, noteAmountZat, count)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	addrOut, addrErrOut, err := c.execFn(ctx, c.bin, c.baseArgs("--nosync", "addresses"))
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: %v", ErrAmbiguousSubmission, err)
		}
		return "", ClassifyOperationError(zingoErrDetail(addrOut, addrErrOut, err))
	}
	var addrs []struct {
		HasOrchard     bool   `json:"has_orchard"`
		EncodedAddress string `json:"encoded_address"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(addrOut), &addrs); err != nil {
		return "", fmt.Errorf("%w: decode zingo addresses: %v", ErrPermanentRejection, err)
	}
	selfAddr := ""
	for _, a := range addrs {
		if a.HasOrchard && a.EncodedAddress != "" {
			selfAddr = a.EncodedAddress
			break
		}
	}
	if selfAddr == "" && len(addrs) > 0 {
		selfAddr = addrs[0].EncodedAddress
	}
	if selfAddr == "" {
		return "", fmt.Errorf("%w: zingo wallet returned no addresses", ErrPermanentRejection)
	}

	type sendEntry struct {
		Address string `json:"address"`
		Amount  int64  `json:"amount"`
	}
	entries := make([]sendEntry, count)
	for i := 0; i < count; i++ {
		entries[i] = sendEntry{
			Address: selfAddr,
			Amount:  noteAmountZat,
		}
	}
	payload, err := json.Marshal(entries)
	if err != nil {
		return "", fmt.Errorf("%w: marshal split payload: %v", ErrPermanentRejection, err)
	}

	return c.execQuickSendLocked(ctx, "quicksend", string(payload))
}

func (c *ZingoClient) execQuickSend(ctx context.Context, subcmd ...string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.execQuickSendLocked(ctx, subcmd...)
}

func (c *ZingoClient) execQuickSendLocked(ctx context.Context, subcmd ...string) (string, error) {
	stdout, stderr, err := c.execFn(ctx, c.bin, c.baseArgs("--waitsync", subcmd...))
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: %s", ErrAmbiguousSubmission, zingoErrDetail(stdout, stderr, err))
		}
		return "", ClassifyOperationError(zingoErrDetail(stdout, stderr, err))
	}

	var resp struct {
		TxIDs []string `json:"txids"`
		Error string   `json:"error"`
	}
	if decErr := json.Unmarshal(bytes.TrimSpace(stdout), &resp); decErr != nil {
		return "", fmt.Errorf("%w: unexpected zingo quicksend output: %s", ErrAmbiguousSubmission, zingoErrDetail(stdout, stderr, decErr))
	}
	if resp.Error != "" {
		return "", ClassifyOperationError(resp.Error)
	}
	if len(resp.TxIDs) == 0 || strings.TrimSpace(resp.TxIDs[0]) == "" {
		return "", fmt.Errorf("%w: zingo quicksend returned no txids", ErrAmbiguousSubmission)
	}

	txid := strings.TrimSpace(resp.TxIDs[0])
	opid := zingoOpPrefix + txid

	c.opsMu.Lock()
	c.ops[opid] = OperationStatus{
		OpID:   opid,
		Status: OpStatusSuccess,
		TxID:   txid,
	}
	c.opsMu.Unlock()

	return opid, nil
}

func (c *ZingoClient) GetOperationStatus(_ context.Context, opid string) (OperationStatus, error) {
	c.opsMu.Lock()
	st, ok := c.ops[opid]
	c.opsMu.Unlock()
	if ok {
		return st, nil
	}

	// Synthetic zingo:<txid> opids encode a completed broadcast txid directly,
	// so recovery stays restart-safe without re-sending.
	if txid, found := strings.CutPrefix(opid, zingoOpPrefix); found && isValidTxIDHex(txid) {
		return OperationStatus{
			OpID:   opid,
			Status: OpStatusSuccess,
			TxID:   txid,
		}, nil
	}

	return OperationStatus{
		OpID:   opid,
		Status: OpStatusNotFound,
	}, nil
}

func (c *ZingoClient) GetOperationResult(ctx context.Context, opid string) (OperationStatus, error) {
	st, err := c.GetOperationStatus(ctx, opid)
	if err != nil {
		return OperationStatus{}, err
	}
	c.opsMu.Lock()
	delete(c.ops, opid)
	c.opsMu.Unlock()
	return st, nil
}

func isValidTxIDHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
