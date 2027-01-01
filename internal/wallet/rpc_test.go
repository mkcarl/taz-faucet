package wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

type capturedRPC struct {
	Method string
	Params []json.RawMessage
	Raw    string
}

func decodeCapturedRPC(t *testing.T, body []byte) capturedRPC {
	t.Helper()
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("unmarshal rpc request %q: %v", string(body), err)
	}
	return capturedRPC{
		Method: req.Method,
		Params: req.Params,
		Raw:    string(body),
	}
}

func TestRPCClient_NodeCookieAuthAndRotation(t *testing.T) {
	cookiePath := filepath.Join(t.TempDir(), ".cookie")
	if err := os.WriteFile(cookiePath, []byte("__cookie__:secret1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	expectedPass := "secret1"
	chain := "test"

	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		mu.Lock()
		wantPass := expectedPass
		curChain := chain
		mu.Unlock()

		if !ok || user != "__cookie__" || pass != wantPass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"result":{"chain":"`+curChain+`","blocks":3000123,"mediantime":1700000100},"error":null,"id":1}`)
	}))
	defer nodeSrv.Close()

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer walletSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:    nodeSrv.URL,
		ZcashWalletRPCURL:  walletSrv.URL,
		ZcashRPCCookieFile: cookiePath,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	info, err := client.GetNodeStatus(ctx)
	if err != nil {
		t.Fatalf("GetNodeStatus: %v", err)
	}
	if info.Chain != "test" || info.ChainTipHeight != 3000123 || info.TipTimeUnix != 1700000100 {
		t.Fatalf("unexpected NodeChainInfo: %+v", info)
	}

	// Simulate zebrad restart rotating cookie file mid-flight.
	mu.Lock()
	expectedPass = "secret2"
	mu.Unlock()
	if err := os.WriteFile(cookiePath, []byte("__cookie__:secret2\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	info2, err := client.GetNodeStatus(ctx)
	if err != nil {
		t.Fatalf("GetNodeStatus after cookie rotation: %v", err)
	}
	if info2.ChainTipHeight != 3000123 {
		t.Fatalf("unexpected height after rotation: %d", info2.ChainTipHeight)
	}

	// Reject mainnet/regtest chains.
	for _, badChain := range []string{"main", "regtest"} {
		mu.Lock()
		chain = badChain
		mu.Unlock()
		if _, err := client.GetNodeStatus(ctx); !errors.Is(err, ErrWrongNetwork) {
			t.Fatalf("expected ErrWrongNetwork for chain %q, got %v", badChain, err)
		}
	}
}

func TestRPCClient_GetWalletStatusAndDustExclusion(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		w.Header().Set("Content-Type", "application/json")
		switch cap.Method {
		case "getwalletinfo":
			_, _ = io.WriteString(w, `{"result":{"synced_height":3000100},"error":null,"id":1}`)
		case "z_listunspent":
			minconf := string(cap.Params[0])
			if minconf == "1" {
				// Account 0 has:
				// - 0.25000000 (ready >= 0.20025)
				// - 0.20025000 (ready == minNoteZat)
				// - 0.10000000 (spendable, not ready for 0.20025)
				// - 0.00024999 (dust < 25,000 zat)
				// - 0.50000000 with spendable=false (ignored)
				// - 1.00000000 in account=1 (ignored)
				_, _ = io.WriteString(w, `{"result":[
					{"account":0,"amount":0.25000000,"confirmations":3,"spendable":true},
					{"account":0,"amount":0.20025000,"confirmations":2,"spendable":true},
					{"account":0,"amount":0.10000000,"confirmations":1,"spendable":true},
					{"account":0,"amount":0.00024999,"confirmations":5,"spendable":true},
					{"account":0,"amount":0.50000000,"confirmations":5,"spendable":false},
					{"account":1,"amount":1.00000000,"confirmations":5,"spendable":true}
				],"error":null,"id":2}`)
			} else {
				// minconf=0 includes unconfirmed change of 0.34567891 in account 0 and 0.9 in account 1
				_, _ = io.WriteString(w, `{"result":[
					{"account":0,"amount":0.25000000,"confirmations":3,"spendable":true},
					{"account":0,"amount":0.34567891,"confirmations":0,"spendable":true},
					{"account":1,"amount":0.90000000,"confirmations":0,"spendable":true}
				],"error":null,"id":3}`)
			}
		default:
			t.Fatalf("unexpected method %s", cap.Method)
		}
	}))
	defer walletSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := client.GetWalletStatus(context.Background(), 20_025_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	wantSpendable := int64(25_000_000 + 20_025_000 + 10_000_000 + 24_999)
	if st.SpendableZat != wantSpendable {
		t.Fatalf("SpendableZat = %d, want %d", st.SpendableZat, wantSpendable)
	}
	if st.UnconfirmedZat != 34_567_891 {
		t.Fatalf("UnconfirmedZat = %d, want 34567891", st.UnconfirmedZat)
	}
	if st.ReadyNoteCount != 2 {
		t.Fatalf("ReadyNoteCount = %d, want 2", st.ReadyNoteCount)
	}
	if st.SyncedHeight != 3000100 {
		t.Fatalf("SyncedHeight = %d, want 3000100", st.SyncedHeight)
	}

	// Even when minNoteZat == 10_000 (< DustThresholdZat), dust < 25_000 must still be excluded.
	stLowThreshold, err := client.GetWalletStatus(context.Background(), 10_000)
	if err != nil {
		t.Fatal(err)
	}
	if stLowThreshold.ReadyNoteCount != 3 {
		t.Fatalf("ReadyNoteCount with low threshold (dust excluded) = %d, want 3", stLowThreshold.ReadyNoteCount)
	}
}

func TestRPCClient_SendClaimPrivacyMemoAndNoAutoEscalation(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	var mu sync.Mutex
	var sendCalls []capturedRPC
	var sendErr string

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		w.Header().Set("Content-Type", "application/json")
		switch cap.Method {
		case "z_getaddressforaccount":
			_, _ = io.WriteString(w, `{"result":{"address":"utest1faucetaccount"},"error":null,"id":1}`)
		case "z_sendmany":
			mu.Lock()
			sendCalls = append(sendCalls, cap)
			errMsg := sendErr
			mu.Unlock()
			if errMsg != "" {
				_, _ = io.WriteString(w, `{"result":null,"error":{"code":-4,"message":`+mustJSONString(t, errMsg)+`},"id":2}`)
				return
			}
			_, _ = io.WriteString(w, `{"result":"opid-123","error":null,"id":2}`)
		case "z_validateaddress":
			_, _ = io.WriteString(w, `{"result":{"isvalid":true,"address":"utest1dest","address_type":"unified"},"error":null,"id":3}`)
		case "z_getoperationstatus":
			_, _ = io.WriteString(w, `{"result":[{"id":"opid-123","status":"success","result":{"txid":"abcd"}}],"error":null,"id":4}`)
		case "z_getoperationresult":
			_, _ = io.WriteString(w, `{"result":[{"id":"opid-123","status":"success","result":{"txid":"abcd"}}],"error":null,"id":5}`)
		default:
			t.Fatalf("unexpected method %s", cap.Method)
		}
	}))
	defer walletSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// ValidateAddress
	valRes, err := client.ValidateAddress(ctx, "utest1dest")
	if err != nil || !valRes.Valid || valRes.AddressType != "unified" {
		t.Fatalf("unexpected ValidateAddress result: %+v, err=%v", valRes, err)
	}

	// 1. Orchard -> FullPrivacy + memo included + json.Number amount
	opid, err := client.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1dest",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_001,
		MemoHex:      "53656e74",
	})
	if err != nil || opid != "opid-123" {
		t.Fatalf("SendClaim orchard failed: opid=%q err=%v", opid, err)
	}

	// 2. Sapling -> AllowRevealedAmounts + memo included
	_, err = client.SendClaim(ctx, SendClaimRequest{
		Address:      "ztestsapling1dest",
		ReceiverType: zcash.ReceiverSapling,
		AmountZat:    12_500_000,
		MemoHex:      "53656e74",
	})
	if err != nil {
		t.Fatalf("SendClaim sapling failed: %v", err)
	}

	// 3. Transparent P2PKH & P2SH -> AllowRevealedRecipients + memo MUST BE OMITTED
	_, err = client.SendClaim(ctx, SendClaimRequest{
		Address:      "tmTransparent",
		ReceiverType: zcash.ReceiverP2PKH,
		AmountZat:    10_000_000,
		MemoHex:      "53656e74",
	})
	if err != nil {
		t.Fatalf("SendClaim p2pkh failed: %v", err)
	}
	_, err = client.SendClaim(ctx, SendClaimRequest{
		Address:      "t2Transparent",
		ReceiverType: zcash.ReceiverP2SH,
		AmountZat:    10_000_000,
		MemoHex:      "53656e74",
	})
	if err != nil {
		t.Fatalf("SendClaim p2sh failed: %v", err)
	}

	mu.Lock()
	calls := append([]capturedRPC(nil), sendCalls...)
	mu.Unlock()
	if len(calls) != 4 {
		t.Fatalf("expected 4 z_sendmany calls, got %d", len(calls))
	}

	// Verify exact JSON wire formatting on Orchard call: unquoted amount 0.10000001, minconf=1, fee=null, FullPrivacy
	if !bytes.Contains([]byte(calls[0].Raw), []byte(`"amount":0.10000001`)) {
		t.Fatalf("expected unquoted JSON number amount 0.10000001 in %s", calls[0].Raw)
	}
	if string(calls[0].Params[2]) != "1" || string(calls[0].Params[3]) != "null" || string(calls[0].Params[4]) != `"FullPrivacy"` {
		t.Fatalf("unexpected orchard z_sendmany params: %s", calls[0].Raw)
	}
	if !bytes.Contains(calls[0].Params[1], []byte(`"memo":"53656e74"`)) {
		t.Fatalf("expected memo in orchard call: %s", string(calls[0].Params[1]))
	}

	// Sapling -> AllowRevealedAmounts + memo
	if string(calls[1].Params[4]) != `"AllowRevealedAmounts"` || !bytes.Contains(calls[1].Params[1], []byte(`"memo":"53656e74"`)) {
		t.Fatalf("unexpected sapling z_sendmany params: %s", calls[1].Raw)
	}

	// P2PKH & P2SH -> AllowRevealedRecipients + NO memo key at all
	for _, idx := range []int{2, 3} {
		if string(calls[idx].Params[4]) != `"AllowRevealedRecipients"` {
			t.Fatalf("expected AllowRevealedRecipients, got %s", string(calls[idx].Params[4]))
		}
		if bytes.Contains(calls[idx].Params[1], []byte(`"memo"`)) {
			t.Fatalf("memo must be omitted on transparent destination: %s", string(calls[idx].Params[1]))
		}
	}

	// 4. Verify NO auto-escalation when FullPrivacy fails + error classification.
	mu.Lock()
	sendErr = "Insufficient funds: could not satisfy privacy policy FullPrivacy"
	beforeCount := len(sendCalls)
	mu.Unlock()

	_, err = client.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1dest",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	})
	if !IsTransientInsufficientFunds(err) {
		t.Fatalf("expected transient insufficient funds error, got %v", err)
	}
	mu.Lock()
	afterCount := len(sendCalls)
	mu.Unlock()
	if afterCount-beforeCount != 1 {
		t.Fatalf("expected exactly 1 z_sendmany attempt (no auto-escalation), got %d", afterCount-beforeCount)
	}

	// 5. Permanent rejection classification
	mu.Lock()
	sendErr = "Invalid address parameter"
	mu.Unlock()
	_, err = client.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1dest",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	})
	if !IsPermanentRejection(err) {
		t.Fatalf("expected permanent rejection error, got %v", err)
	}

	// Operation status & result
	st, err := client.GetOperationStatus(ctx, "opid-123")
	if err != nil || st.Status != OpStatusSuccess || st.TxID != "abcd" {
		t.Fatalf("unexpected GetOperationStatus: %+v, err=%v", st, err)
	}
	res, err := client.GetOperationResult(ctx, "opid-123")
	if err != nil || res.Status != OpStatusSuccess || res.TxID != "abcd" {
		t.Fatalf("unexpected GetOperationResult: %+v, err=%v", res, err)
	}
}

func TestRPCClient_SplitNotesAndAmbiguousTimeout(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	var slowMode sync.Mutex
	isSlow := false
	var splitCapture capturedRPC

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		w.Header().Set("Content-Type", "application/json")
		switch cap.Method {
		case "z_getaddressforaccount":
			_, _ = io.WriteString(w, `{"result":"utest1self","error":null,"id":1}`)
		case "z_sendmany":
			slowMode.Lock()
			slow := isSlow
			slowMode.Unlock()
			if slow {
				time.Sleep(150 * time.Millisecond)
				return
			}
			splitCapture = cap
			_, _ = io.WriteString(w, `{"result":"opid-split-1","error":null,"id":2}`)
		case "z_getoperationstatus":
			_, _ = io.WriteString(w, `{"result":[],"error":null,"id":3}`)
		}
	}))
	defer walletSrv.Close()

	client, err := NewRPCClientWithHTTP(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	}, &http.Client{Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	opid, err := client.SplitNotes(context.Background(), 20_025_000, 3)
	if err != nil || opid != "opid-split-1" {
		t.Fatalf("SplitNotes failed: opid=%q err=%v", opid, err)
	}
	if string(splitCapture.Params[4]) != `"FullPrivacy"` {
		t.Fatalf("expected FullPrivacy for SplitNotes, got %s", string(splitCapture.Params[4]))
	}
	var outputs []map[string]any
	dec := json.NewDecoder(bytes.NewReader(splitCapture.Params[1]))
	dec.UseNumber()
	if err := dec.Decode(&outputs); err != nil {
		t.Fatal(err)
	}
	if len(outputs) != 3 {
		t.Fatalf("expected 3 split outputs, got %d", len(outputs))
	}
	for i, out := range outputs {
		if out["address"] != "utest1self" || out["amount"] != json.Number("0.20025000") {
			t.Fatalf("unexpected split output[%d]: %+v", i, out)
		}
	}

	// Empty z_getoperationstatus -> OpStatusNotFound
	notFound, err := client.GetOperationStatus(context.Background(), "opid-missing")
	if err != nil || notFound.Status != OpStatusNotFound {
		t.Fatalf("expected OpStatusNotFound, got %+v, err=%v", notFound, err)
	}

	// HTTP timeout on z_sendmany -> ErrAmbiguousSubmission
	slowMode.Lock()
	isSlow = true
	slowMode.Unlock()
	_, err = client.SendClaim(context.Background(), SendClaimRequest{
		Address:      "utest1dest",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	})
	if !IsAmbiguousError(err) {
		t.Fatalf("expected ErrAmbiguousSubmission on timeout, got %v", err)
	}
}

func TestRPCClient_ZalletFormatAndScientificNotation(t *testing.T) {
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer nodeSrv.Close()

	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		w.Header().Set("Content-Type", "application/json")
		switch cap.Method {
		case "getwalletinfo":
			_, _ = io.WriteString(w, `{"result":{"synced_height":3000500},"error":null,"id":1}`)
		case "z_listunspent":
			minconf := string(cap.Params[0])
			if minconf == "1" {
				// Mix of:
				// 1. Real zallet entry: value, valueZat, is_watch_only=false, account_uuid (no spendable/amount/account) -> 0.50000000 TAZ (ready)
				// 2. Real zallet watch-only entry: is_watch_only=true -> skipped
				// 3. Real zallet value without valueZat -> 0.25000000 TAZ (ready)
				// 4. Scientific-notation amount (1e-8) WITH valueZat=1 -> 1 zat (dust, not ready)
				// 5. Scientific-notation amount (1e-8) WITHOUT valueZat -> 1 zat (dust, not ready)
				// 6. Scientific-notation value (2.5e-5) WITHOUT valueZat -> 2500 zat (dust, not ready)
				_, _ = io.WriteString(w, `{"result":[
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":0.50000000,"valueZat":50000000,"confirmations":4,"is_watch_only":false},
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":9.00000000,"valueZat":900000000,"confirmations":4,"is_watch_only":true},
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":0.25000000,"confirmations":2,"is_watch_only":false},
					{"account":0,"amount":1e-8,"valueZat":1,"confirmations":10,"spendable":true},
					{"account":0,"amount":1e-8,"confirmations":10,"spendable":true},
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":2.5e-5,"confirmations":3,"is_watch_only":false}
				],"error":null,"id":2}`)
			} else {
				// minconf=0 includes unconfirmed zallet note (is_watch_only=false) + watch-only unconfirmed (skipped) + sci-notation unconfirmed
				_, _ = io.WriteString(w, `{"result":[
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":0.10000000,"valueZat":10000000,"confirmations":0,"is_watch_only":false},
					{"account_uuid":"00000000-0000-0000-0000-000000000001","value":0.80000000,"valueZat":80000000,"confirmations":0,"is_watch_only":true},
					{"account":0,"amount":1e-8,"confirmations":0,"spendable":true}
				],"error":null,"id":3}`)
			}
		default:
			t.Fatalf("unexpected method %s", cap.Method)
		}
	}))
	defer walletSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: walletSrv.URL,
		ZcashAccount:      0,
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := client.GetWalletStatus(context.Background(), 20_025_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	wantSpendable := int64(50_000_000 + 25_000_000 + 1 + 1 + 2_500)
	if st.SpendableZat != wantSpendable {
		t.Fatalf("SpendableZat = %d, want %d", st.SpendableZat, wantSpendable)
	}
	wantUnconfirmed := int64(10_000_000 + 1)
	if st.UnconfirmedZat != wantUnconfirmed {
		t.Fatalf("UnconfirmedZat = %d, want %d", st.UnconfirmedZat, wantUnconfirmed)
	}
	if st.ReadyNoteCount != 2 {
		t.Fatalf("ReadyNoteCount = %d, want 2", st.ReadyNoteCount)
	}
}

func TestRPCClient_GetNodeStatus_Zebra8BestBlockHeaderFallback(t *testing.T) {
	const bestHash = "0000014bc0d927a09ce11a8513e1274ac82e686477929aa44e944cee21300733"
	const wantTime int64 = 1798700636

	var calls []string
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		calls = append(calls, cap.Method)
		w.Header().Set("Content-Type", "application/json")
		switch cap.Method {
		case "getblockchaininfo":
			_, _ = io.WriteString(w, `{"result":{"chain":"test","blocks":4806433,"bestblockhash":"`+bestHash+`"},"error":null,"id":1}`)
		case "getblockheader":
			if len(cap.Params) != 2 {
				t.Fatalf("expected 2 params for getblockheader, got %d", len(cap.Params))
			}
			var gotHash string
			if err := json.Unmarshal(cap.Params[0], &gotHash); err != nil || gotHash != bestHash {
				t.Fatalf("unexpected getblockheader hash param: %s", string(cap.Params[0]))
			}
			var verbose bool
			if err := json.Unmarshal(cap.Params[1], &verbose); err != nil || !verbose {
				t.Fatalf("expected verbose=true for getblockheader, got %s", string(cap.Params[1]))
			}
			_, _ = io.WriteString(w, `{"result":{"hash":"`+bestHash+`","height":4806433,"time":1798700636},"error":null,"id":2}`)
		default:
			t.Fatalf("unexpected method %s", cap.Method)
		}
	}))
	defer nodeSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:   nodeSrv.URL,
		ZcashWalletRPCURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}

	info, err := client.GetNodeStatus(context.Background())
	if err != nil {
		t.Fatalf("GetNodeStatus: %v", err)
	}
	if info.Chain != "test" || info.ChainTipHeight != 4806433 || info.TipTimeUnix != wantTime {
		t.Fatalf("unexpected NodeChainInfo: %+v", info)
	}
	if len(calls) != 2 || calls[0] != "getblockchaininfo" || calls[1] != "getblockheader" {
		t.Fatalf("unexpected RPC call sequence: %v", calls)
	}
}

func TestRPCClient_QueryOperation_ZalletTxIDsArray(t *testing.T) {
	walletSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap := decodeCapturedRPC(t, body)
		if cap.Method != "z_getoperationstatus" {
			t.Fatalf("unexpected method %s", cap.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"result":[{"id":"opid-arr-1","status":"success","result":{"txids":["txid-from-array"]}}],"error":null,"id":1}`)
	}))
	defer walletSrv.Close()

	client, err := NewRPCClient(config.Config{
		ZcashNodeRPCURL:   "http://127.0.0.1:1",
		ZcashWalletRPCURL: walletSrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := client.GetOperationStatus(context.Background(), "opid-arr-1")
	if err != nil {
		t.Fatalf("GetOperationStatus: %v", err)
	}
	if st.Status != OpStatusSuccess || st.TxID != "txid-from-array" {
		t.Fatalf("unexpected OperationStatus: %+v", st)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
