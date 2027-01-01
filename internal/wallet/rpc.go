package wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

type RPCClient struct {
	nodeURL    string
	walletURL  string
	cookieFile string
	rpcUser    string
	rpcPass    string
	account    int64
	httpClient *http.Client

	reqID atomic.Uint64

	cookieMu   sync.Mutex
	cookieUser string
	cookiePass string
}

// NewRPCClient constructs a WalletClient backed by zebrad (node) and zallet (wallet) JSON-RPC.
func NewRPCClient(cfg config.Config) (*RPCClient, error) {
	return NewRPCClientWithHTTP(cfg, &http.Client{Timeout: 30 * time.Second})
}

// NewRPCClientWithHTTP constructs an RPCClient using the supplied http.Client.
func NewRPCClientWithHTTP(cfg config.Config, httpClient *http.Client) (*RPCClient, error) {
	if strings.TrimSpace(cfg.ZcashNodeRPCURL) == "" {
		return nil, errors.New("ZCASH_NODE_RPC_URL is required for rpc wallet driver")
	}
	if strings.TrimSpace(cfg.ZcashWalletRPCURL) == "" {
		return nil, errors.New("ZCASH_WALLET_RPC_URL is required for rpc wallet driver")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &RPCClient{
		nodeURL:    strings.TrimSpace(cfg.ZcashNodeRPCURL),
		walletURL:  strings.TrimSpace(cfg.ZcashWalletRPCURL),
		cookieFile: strings.TrimSpace(cfg.ZcashRPCCookieFile),
		rpcUser:    strings.TrimSpace(cfg.ZcashRPCUser),
		rpcPass:    cfg.ZcashRPCPass,
		account:    cfg.ZcashAccount,
		httpClient: httpClient,
	}, nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message)
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func (c *RPCClient) readCookieCredentials(forceRefresh bool) (string, string, bool, error) {
	if c.cookieFile == "" {
		return "", "", false, nil
	}
	c.cookieMu.Lock()
	defer c.cookieMu.Unlock()

	if !forceRefresh && (c.cookieUser != "" || c.cookiePass != "") {
		// Still re-read if possible so restarted zebrad cookies are picked up promptly,
		// falling back only on transient errors if needed.
	}
	data, err := os.ReadFile(c.cookieFile)
	if err != nil {
		return "", "", true, fmt.Errorf("read ZCASH_RPC_COOKIE_FILE: %w", err)
	}
	trimmed := strings.TrimRight(string(data), "\r\n")
	user, pass, ok := strings.Cut(trimmed, ":")
	if !ok || user == "" {
		return "", "", true, errors.New("malformed ZCASH_RPC_COOKIE_FILE: expected user:pass")
	}
	c.cookieUser = user
	c.cookiePass = pass
	return user, pass, true, nil
}

func (c *RPCClient) callRPC(ctx context.Context, endpoint string, useCookie bool, method string, params []any, out any) error {
	if params == nil {
		params = []any{}
	}
	payload := rpcRequest{
		JSONRPC: "1.0",
		ID:      c.reqID.Add(1),
		Method:  method,
		Params:  params,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal rpc request %s: %w", method, err)
	}

	var lastStatus int
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return fmt.Errorf("build rpc request %s: %w", method, err)
		}
		req.Header.Set("Content-Type", "application/json")

		if useCookie && c.cookieFile != "" {
			user, pass, _, err := c.readCookieCredentials(attempt > 0)
			if err != nil {
				return err
			}
			req.SetBasicAuth(user, pass)
		} else if c.rpcUser != "" {
			req.SetBasicAuth(c.rpcUser, c.rpcPass)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("rpc %s transport error: %w", method, err)
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode

		if resp.StatusCode == http.StatusUnauthorized && useCookie && c.cookieFile != "" && attempt == 0 {
			continue
		}
		if readErr != nil {
			return fmt.Errorf("read rpc %s response: %w", method, readErr)
		}

		var rpcResp rpcResponse
		dec := json.NewDecoder(bytes.NewReader(respBytes))
		dec.UseNumber()
		if err := dec.Decode(&rpcResp); err != nil {
			if resp.StatusCode >= 400 {
				return fmt.Errorf("rpc %s http status %d", method, resp.StatusCode)
			}
			return fmt.Errorf("decode rpc %s response: %w", method, err)
		}
		if rpcResp.Error != nil {
			return rpcResp.Error
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("rpc %s http status %d", method, resp.StatusCode)
		}
		if out != nil && len(rpcResp.Result) > 0 && !bytes.Equal(bytes.TrimSpace(rpcResp.Result), []byte("null")) {
			outDec := json.NewDecoder(bytes.NewReader(rpcResp.Result))
			outDec.UseNumber()
			if err := outDec.Decode(out); err != nil {
				return fmt.Errorf("decode rpc %s result: %w", method, err)
			}
		}
		return nil
	}

	return fmt.Errorf("rpc %s unauthorized (status %d)", method, lastStatus)
}

func decodeNumberInt64(n json.Number) (int64, error) {
	if n == "" {
		return 0, nil
	}
	return n.Int64()
}

func (c *RPCClient) GetNodeStatus(ctx context.Context) (NodeChainInfo, error) {
	var raw struct {
		Chain         string      `json:"chain"`
		Blocks        json.Number `json:"blocks"`
		Time          json.Number `json:"time"`
		MedianTime    json.Number `json:"mediantime"`
		BestBlockHash string      `json:"bestblockhash"`
	}
	if err := c.callRPC(ctx, c.nodeURL, true, "getblockchaininfo", nil, &raw); err != nil {
		return NodeChainInfo{}, err
	}
	if raw.Chain != "test" {
		return NodeChainInfo{}, fmt.Errorf("%w: got chain %q", ErrWrongNetwork, raw.Chain)
	}
	blocks, err := decodeNumberInt64(raw.Blocks)
	if err != nil {
		return NodeChainInfo{}, fmt.Errorf("invalid blocks in getblockchaininfo: %w", err)
	}
	tipTime, err := decodeNumberInt64(raw.Time)
	if err != nil {
		return NodeChainInfo{}, fmt.Errorf("invalid time in getblockchaininfo: %w", err)
	}
	if tipTime == 0 {
		tipTime, err = decodeNumberInt64(raw.MedianTime)
		if err != nil {
			return NodeChainInfo{}, fmt.Errorf("invalid mediantime in getblockchaininfo: %w", err)
		}
	}
	// Zebra 8.x omits time/mediantime from getblockchaininfo; fall back to getblockheader.
	if tipTime == 0 && raw.BestBlockHash != "" {
		var hdr struct {
			Time       json.Number `json:"time"`
			MedianTime json.Number `json:"mediantime"`
		}
		if err := c.callRPC(ctx, c.nodeURL, true, "getblockheader", []any{raw.BestBlockHash, true}, &hdr); err != nil {
			return NodeChainInfo{}, fmt.Errorf("getblockheader tip time fallback: %w", err)
		}
		tipTime, err = decodeNumberInt64(hdr.Time)
		if err != nil {
			return NodeChainInfo{}, fmt.Errorf("invalid time in getblockheader: %w", err)
		}
		if tipTime == 0 {
			tipTime, err = decodeNumberInt64(hdr.MedianTime)
			if err != nil {
				return NodeChainInfo{}, fmt.Errorf("invalid mediantime in getblockheader: %w", err)
			}
		}
	}
	return NodeChainInfo{
		Chain:          raw.Chain,
		ChainTipHeight: blocks,
		TipTimeUnix:    tipTime,
	}, nil
}

func (c *RPCClient) ValidateAddress(ctx context.Context, addr string) (AddressValidationResult, error) {
	var raw struct {
		IsValid     bool   `json:"isvalid"`
		Address     string `json:"address"`
		AddressType string `json:"address_type"`
	}
	if err := c.callRPC(ctx, c.walletURL, false, "z_validateaddress", []any{addr}, &raw); err != nil {
		return AddressValidationResult{}, err
	}
	resolvedAddr := raw.Address
	if resolvedAddr == "" {
		resolvedAddr = addr
	}
	return AddressValidationResult{
		Valid:       raw.IsValid,
		Address:     resolvedAddr,
		AddressType: raw.AddressType,
	}, nil
}

type unspentEntry struct {
	Account       *int64      `json:"account"`
	Amount        json.Number `json:"amount"`
	Value         json.Number `json:"value"`
	ValueZat      *int64      `json:"valueZat"`
	Confirmations json.Number `json:"confirmations"`
	Spendable     *bool       `json:"spendable"`
	IsWatchOnly   *bool       `json:"is_watch_only"`
}

func (e unspentEntry) isSpendable() bool {
	if e.Spendable != nil {
		return *e.Spendable
	}
	if e.IsWatchOnly != nil {
		return !*e.IsWatchOnly
	}
	return false
}

func parseTAZNumberToZat(raw string) (int64, error) {
	if zat, err := config.ParseTAZToZat(raw); err == nil {
		return zat, nil
	}
	if !strings.ContainsAny(raw, "eE") || strings.ContainsRune(raw, '/') {
		return config.ParseTAZToZat(raw)
	}
	r, ok := new(big.Rat).SetString(raw)
	if !ok {
		return 0, fmt.Errorf("invalid TAZ amount %q", raw)
	}
	if r.Sign() < 0 {
		return 0, fmt.Errorf("invalid TAZ amount %q: must be non-negative", raw)
	}
	r.Mul(r, big.NewRat(config.ZatPerTAZ, 1))
	if !r.IsInt() {
		return 0, fmt.Errorf("invalid TAZ amount %q: sub-zatoshi precision", raw)
	}
	num := r.Num()
	if !num.IsInt64() {
		return 0, fmt.Errorf("invalid TAZ amount %q: overflow", raw)
	}
	return num.Int64(), nil
}

func (e unspentEntry) amountZat() (int64, error) {
	if e.ValueZat != nil {
		if *e.ValueZat < 0 {
			return 0, fmt.Errorf("negative valueZat %d", *e.ValueZat)
		}
		return *e.ValueZat, nil
	}
	if e.Amount != "" {
		return parseTAZNumberToZat(e.Amount.String())
	}
	if e.Value != "" {
		return parseTAZNumberToZat(e.Value.String())
	}
	return 0, errors.New("missing amount in z_listunspent entry")
}

func (c *RPCClient) GetWalletStatus(ctx context.Context, minNoteZat int64) (WalletBalanceInfo, error) {
	syncedHeight, err := c.queryWalletSyncedHeight(ctx)
	if err != nil {
		return WalletBalanceInfo{}, err
	}

	var confirmedNotes []unspentEntry
	if err := c.callRPC(ctx, c.walletURL, false, "z_listunspent", []any{1}, &confirmedNotes); err != nil {
		return WalletBalanceInfo{}, err
	}

	var allNotes []unspentEntry
	if err := c.callRPC(ctx, c.walletURL, false, "z_listunspent", []any{0}, &allNotes); err != nil {
		return WalletBalanceInfo{}, err
	}

	var spendableZat int64
	var readyNotes int
	for _, entry := range confirmedNotes {
		if !entry.isSpendable() {
			continue
		}
		if entry.Account != nil && *entry.Account != c.account {
			continue
		}
		zat, err := entry.amountZat()
		if err != nil {
			return WalletBalanceInfo{}, fmt.Errorf("parse confirmed note amount: %w", err)
		}
		spendableZat += zat
		if zat >= DustThresholdZat && zat >= minNoteZat {
			readyNotes++
		}
	}

	var unconfirmedZat int64
	for _, entry := range allNotes {
		if !entry.isSpendable() {
			continue
		}
		if entry.Account != nil && *entry.Account != c.account {
			continue
		}
		confs, err := decodeNumberInt64(entry.Confirmations)
		if err != nil {
			return WalletBalanceInfo{}, fmt.Errorf("parse unspent confirmations: %w", err)
		}
		if confs == 0 {
			zat, err := entry.amountZat()
			if err != nil {
				return WalletBalanceInfo{}, fmt.Errorf("parse unconfirmed note amount: %w", err)
			}
			unconfirmedZat += zat
		}
	}

	return WalletBalanceInfo{
		SyncedHeight:   syncedHeight,
		SpendableZat:   spendableZat,
		UnconfirmedZat: unconfirmedZat,
		ReadyNoteCount: readyNotes,
	}, nil
}

func (c *RPCClient) queryWalletSyncedHeight(ctx context.Context) (int64, error) {
	var info struct {
		SyncedHeight json.Number `json:"synced_height"`
		WalletHeight json.Number `json:"wallet_height"`
		Blocks       json.Number `json:"blocks"`
	}
	err := c.callRPC(ctx, c.walletURL, false, "getwalletinfo", nil, &info)
	if err == nil {
		for _, candidate := range []json.Number{info.SyncedHeight, info.WalletHeight, info.Blocks} {
			if candidate != "" {
				h, convErr := decodeNumberInt64(candidate)
				if convErr != nil {
					return 0, fmt.Errorf("invalid wallet height: %w", convErr)
				}
				return h, nil
			}
		}
		return 0, nil
	}

	var rpcErr *rpcError
	if errors.As(err, &rpcErr) && rpcErr.Code == -32601 {
		var bal struct {
			Blocks json.Number `json:"blocks"`
		}
		if fbErr := c.callRPC(ctx, c.walletURL, false, "z_gettotalbalance", nil, &bal); fbErr != nil {
			return 0, fbErr
		}
		return decodeNumberInt64(bal.Blocks)
	}
	return 0, err
}

func (c *RPCClient) getAddressForAccount(ctx context.Context) (string, error) {
	var raw json.RawMessage
	if err := c.callRPC(ctx, c.walletURL, false, "z_getaddressforaccount", []any{c.account}, &raw); err != nil {
		return "", err
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil && asString != "" {
		return asString, nil
	}
	var asObj struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(raw, &asObj); err == nil && asObj.Address != "" {
		return asObj.Address, nil
	}
	return "", fmt.Errorf("unexpected z_getaddressforaccount response: %s", string(raw))
}

type sendManyOutput struct {
	Address string      `json:"address"`
	Amount  json.Number `json:"amount"`
	Memo    string      `json:"memo,omitempty"`
}

func (c *RPCClient) SendClaim(ctx context.Context, req SendClaimRequest) (string, error) {
	if req.AmountZat <= 0 {
		return "", fmt.Errorf("%w: claim amount must be positive", ErrPermanentRejection)
	}
	privacyPolicy, err := PrivacyPolicyForReceiver(req.ReceiverType)
	if err != nil {
		return "", err
	}

	fromAddr, err := c.getAddressForAccount(ctx)
	if err != nil {
		var rErr *rpcError
		if errors.As(err, &rErr) {
			return "", ClassifyOperationError(rErr.Message)
		}
		return "", err
	}

	output := sendManyOutput{
		Address: req.Address,
		Amount:  json.Number(config.FormatZatAsTAZ(req.AmountZat)),
	}
	if (req.ReceiverType == zcash.ReceiverOrchard || req.ReceiverType == zcash.ReceiverSapling) && req.MemoHex != "" {
		output.Memo = req.MemoHex
	}

	return c.callSendMany(ctx, fromAddr, []sendManyOutput{output}, privacyPolicy)
}

func (c *RPCClient) SplitNotes(ctx context.Context, noteAmountZat int64, count int) (string, error) {
	if noteAmountZat <= 0 || count < 2 {
		return "", fmt.Errorf("%w: invalid split parameters amount=%d count=%d", ErrPermanentRejection, noteAmountZat, count)
	}

	ua, err := c.getAddressForAccount(ctx)
	if err != nil {
		var rErr *rpcError
		if errors.As(err, &rErr) {
			return "", ClassifyOperationError(rErr.Message)
		}
		return "", err
	}

	amountNum := json.Number(config.FormatZatAsTAZ(noteAmountZat))
	outputs := make([]sendManyOutput, count)
	for i := 0; i < count; i++ {
		outputs[i] = sendManyOutput{
			Address: ua,
			Amount:  amountNum,
		}
	}

	return c.callSendMany(ctx, ua, outputs, PrivacyFull)
}

func (c *RPCClient) callSendMany(ctx context.Context, fromAddr string, outputs []sendManyOutput, privacyPolicy string) (string, error) {
	var raw json.RawMessage
	err := c.callRPC(ctx, c.walletURL, false, "z_sendmany", []any{
		fromAddr,
		outputs,
		1,   // minconf=1
		nil, // fee=null (ZIP-317 automatic)
		privacyPolicy,
	}, &raw)
	if err != nil {
		var rErr *rpcError
		if errors.As(err, &rErr) {
			return "", ClassifyOperationError(rErr.Message)
		}
		return "", fmt.Errorf("%w: %v", ErrAmbiguousSubmission, err)
	}

	var opid string
	if err := json.Unmarshal(raw, &opid); err == nil && opid != "" {
		return opid, nil
	}
	var obj struct {
		OpID string `json:"opid"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && obj.OpID != "" {
		return obj.OpID, nil
	}
	return "", fmt.Errorf("%w: unexpected z_sendmany response %s", ErrAmbiguousSubmission, string(raw))
}

type rawOperationEntry struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Result *struct {
		TxID  string   `json:"txid"`
		TxIDs []string `json:"txids"`
	} `json:"result"`
	Error *struct {
		Code    json.Number `json:"code"`
		Message string      `json:"message"`
	} `json:"error"`
}

func (c *RPCClient) GetOperationStatus(ctx context.Context, opid string) (OperationStatus, error) {
	return c.queryOperation(ctx, "z_getoperationstatus", opid)
}

func (c *RPCClient) GetOperationResult(ctx context.Context, opid string) (OperationStatus, error) {
	return c.queryOperation(ctx, "z_getoperationresult", opid)
}

func (c *RPCClient) queryOperation(ctx context.Context, method, opid string) (OperationStatus, error) {
	var entries []rawOperationEntry
	if err := c.callRPC(ctx, c.walletURL, false, method, []any{[]string{opid}}, &entries); err != nil {
		return OperationStatus{}, err
	}
	if len(entries) == 0 {
		return OperationStatus{
			OpID:   opid,
			Status: OpStatusNotFound,
		}, nil
	}
	e := entries[0]
	st := OperationStatus{
		OpID:   e.ID,
		Status: e.Status,
	}
	if st.OpID == "" {
		st.OpID = opid
	}
	if e.Result != nil {
		if e.Result.TxID != "" {
			st.TxID = e.Result.TxID
		} else if len(e.Result.TxIDs) > 0 {
			st.TxID = e.Result.TxIDs[0]
		}
	}
	if e.Error != nil {
		st.Error = e.Error.Message
		if e.Error.Code != "" {
			if code, err := e.Error.Code.Int64(); err == nil {
				st.ErrorCode = int(code)
			}
		}
	}
	return st, nil
}
