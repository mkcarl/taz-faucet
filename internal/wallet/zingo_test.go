package wallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

const (
	testZingoUA    = "utest16vxpsyqusulxlf3dtzfuxxn78cj8ct6u8j7uztqcn4xrjptm7r2su2t93swlw34lgftnpe9e2cxx0ta5nw7g030kze2xk6pthy3ca64u"
	testZingoTxID  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testZingoTxID2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func testZingoConfig() config.Config {
	return config.Config{
		ZingoCLIBin:    "/usr/local/bin/zingo-cli",
		ZingoServerURL: "https://testnet.zec.rocks:443",
		ZingoDataDir:   "/data/zingo",
	}
}

func TestZingoClient_GetNodeStatus_Info(t *testing.T) {
	t.Parallel()

	var gotArgs []string
	c, err := NewZingoClient(
		testZingoConfig(),
		WithZingoClock(func() int64 { return 1700000123 }),
		WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
			gotArgs = slices.Clone(args)
			return []byte(`{"version":"v0.7.0","git_commit":"0d52a21f5c6908c28b9454f968e6fd0057bef00e","server_uri":"https://testnet.zec.rocks:443/","vendor":"ECC LightWalletD","taddr_support":true,"chain_name":"test","sapling_activation_height":280000,"consensus_branch_id":"42e13092","latest_block_height":4809775}`),
				[]byte("WARNING: nakednet-test-mode\n"), nil
		}),
	)
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	info, err := c.GetNodeStatus(context.Background())
	if err != nil {
		t.Fatalf("GetNodeStatus: %v", err)
	}
	if info.Chain != "test" || info.ChainTipHeight != 4809775 || info.TipTimeUnix != 1700000123 {
		t.Fatalf("unexpected NodeChainInfo: %+v", info)
	}
	wantArgs := []string{"--chain", "testnet", "--server", "https://testnet.zec.rocks:443", "--data-dir", "/data/zingo", "--nosync", "info"}
	if !slices.Equal(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
}

func TestZingoClient_GetNodeStatus_WrongNetwork(t *testing.T) {
	t.Parallel()

	c, err := NewZingoClient(
		testZingoConfig(),
		WithZingoExec(func(_ context.Context, _ string, _ []string) ([]byte, []byte, error) {
			return []byte(`{"chain_name":"main","latest_block_height":3000000}`), nil, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}
	if _, err := c.GetNodeStatus(context.Background()); !errors.Is(err, ErrWrongNetwork) {
		t.Fatalf("expected ErrWrongNetwork, got %v", err)
	}
}

func TestZingoClient_GetNodeStatus_DelegatesToOptionalNodeRPC(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"1.0","id":1,"result":{"chain":"test","blocks":4810000,"time":1798700999},"error":null}`))
	}))
	defer srv.Close()

	cfg := testZingoConfig()
	cfg.ZcashNodeRPCURL = srv.URL

	cliCalled := false
	c, err := NewZingoClient(cfg, WithZingoExec(func(_ context.Context, _ string, _ []string) ([]byte, []byte, error) {
		cliCalled = true
		return nil, nil, errors.New("should not call cli")
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	info, err := c.GetNodeStatus(context.Background())
	if err != nil {
		t.Fatalf("GetNodeStatus: %v", err)
	}
	if cliCalled {
		t.Fatal("expected GetNodeStatus to delegate to nodeRPC")
	}
	if info.ChainTipHeight != 4810000 || info.TipTimeUnix != 1798700999 {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestZingoClient_ValidateAddress(t *testing.T) {
	t.Parallel()

	calls := 0
	c, err := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		calls++
		return []byte(`{"status":"success","chain_name":"test","address_kind":"unified","receivers_available":["orchard"],"only_orchard_ua":"` + testZingoUA + `"}`), nil, nil
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	res, err := c.ValidateAddress(context.Background(), testZingoUA)
	if err != nil {
		t.Fatalf("ValidateAddress valid UA: %v", err)
	}
	if !res.Valid || res.AddressType != "unified" || calls != 1 {
		t.Fatalf("unexpected valid result: %+v (calls=%d)", res, calls)
	}

	// Local validator rejects mainnet/bad address without shelling out to zingo-cli.
	badRes, err := c.ValidateAddress(context.Background(), "t1invalidmainnet")
	if err != nil {
		t.Fatalf("ValidateAddress invalid: %v", err)
	}
	if badRes.Valid || calls != 1 {
		t.Fatalf("expected local reject without cli call, got %+v (calls=%d)", badRes, calls)
	}
}

func TestZingoClient_GetWalletStatus(t *testing.T) {
	t.Parallel()

	balanceText := strings.Join([]string{
		"confirmed_ironwood_balance: 10000000",
		"unconfirmed_ironwood_balance: 500000",
		"confirmed_orchard_balance: 20000000",
		"unconfirmed_orchard_balance: 250000",
		"confirmed_sapling_balance: 0",
		"unconfirmed_sapling_balance: 100000",
		"confirmed_transparent_balance: 0",
		"unconfirmed_transparent_balance: 50000",
	}, "\n")

	notesJSON := `{"ironwood_notes":{"note_summaries":[{"value":50000000,"status":"confirmed"},{"value":10000,"status":"confirmed"}]},"orchard_notes":{"note_summaries":[{"value":30000000,"confirmations":3},{"value":40000000,"confirmations":0}]},"sapling_notes":{"note_summaries":[]}}`

	c, err := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		cmd := args[len(args)-1]
		switch cmd {
		case "spendable_balance":
			if args[len(args)-2] != "--waitsync" {
				t.Errorf("spendable_balance expected --waitsync, got %v", args)
			}
			return []byte(`{"spendable_balance":80000000}`), nil, nil
		case "height":
			return []byte(`{"height":4809775}`), nil, nil
		case "notes":
			return []byte(notesJSON), nil, nil
		case "balance":
			return []byte(balanceText), nil, nil
		default:
			return nil, nil, errors.New("unexpected command: " + cmd)
		}
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	st, err := c.GetWalletStatus(context.Background(), 20_000_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	if st.SyncedHeight != 4809775 || st.SpendableZat != 80_000_000 || st.UnconfirmedZat != 900_000 || st.ReadyNoteCount != 2 {
		t.Fatalf("unexpected WalletBalanceInfo: %+v", st)
	}
}

func TestZingoClient_GetWalletStatus_ReadyNotesFallback(t *testing.T) {
	t.Parallel()

	c, err := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		switch args[len(args)-1] {
		case "spendable_balance":
			return []byte(`{"spendable_balance":50000000}`), nil, nil
		case "height":
			return []byte(`{"height":4809775}`), nil, nil
		case "notes":
			return []byte(`{"ironwood_notes":{"note_summaries":[{"unknown_field":123}]}}`), nil, nil
		case "balance":
			return []byte("unconfirmed_orchard_balance: 0\n"), nil, nil
		default:
			return nil, nil, errors.New("unexpected command")
		}
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	st, err := c.GetWalletStatus(context.Background(), 20_000_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	if st.ReadyNoteCount != 1 {
		t.Fatalf("expected fallback ready note count 1, got %d", st.ReadyNoteCount)
	}
}

func TestParseZingoNotesReadyCount_LiveFormat(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"ironwood_notes": {
			"note_summaries": [
				{
					"value": 500000000,
					"status": "confirmed at block height 4809867",
					"spend_status": "unspent",
					"memo": null,
					"time": 1798787022,
					"txid": "bb6db4747000ec68cafdc74bfeb0c418e7564d2f9aa19d708e6e388d599abf97",
					"output_index": 0,
					"account_id": 0,
					"scope": "external"
				},
				{
					"value": 500000000,
					"status": "confirmed at block height 4809800",
					"spend_status": "spent",
					"output_index": 1
				},
				{
					"value": 500000000,
					"status": "unconfirmed in mempool",
					"spend_status": "unspent",
					"output_index": 2
				},
				{
					"value": 500000000,
					"status": "pending at block height 4809878",
					"spend_status": "unspent",
					"output_index": 3
				}
			]
		},
		"orchard_notes": {"note_summaries": []},
		"sapling_notes": {"note_summaries": []}
	}`)

	ready, parsedAny, err := parseZingoNotesReadyCount(raw, 20_025_000)
	if err != nil {
		t.Fatalf("parseZingoNotesReadyCount: %v", err)
	}
	if !parsedAny || ready != 1 {
		t.Fatalf("got ready=%d parsedAny=%v, want ready=1 parsedAny=true", ready, parsedAny)
	}
}

func TestZingoClient_SendClaim_MemoAndTransparentOmission(t *testing.T) {
	t.Parallel()

	var recordedArgs [][]string
	c, err := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		recordedArgs = append(recordedArgs, slices.Clone(args))
		return []byte(`{"txids":["` + testZingoTxID + `"],"transmissions":[]}`), nil, nil
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	memoHex := hex.EncodeToString([]byte("Sent by taz-faucet"))
	opid, err := c.SendClaim(context.Background(), SendClaimRequest{
		Address:      testZingoUA,
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
		MemoHex:      memoHex,
	})
	if err != nil {
		t.Fatalf("SendClaim orchard: %v", err)
	}
	if opid != "zingo:"+testZingoTxID {
		t.Fatalf("opid = %q, want zingo:%s", opid, testZingoTxID)
	}
	wantShielded := []string{"--chain", "testnet", "--server", "https://testnet.zec.rocks:443", "--data-dir", "/data/zingo", "--waitsync", "quicksend", testZingoUA, "10000000", "Sent by taz-faucet"}
	if !slices.Equal(recordedArgs[0], wantShielded) {
		t.Fatalf("shielded args = %v, want %v", recordedArgs[0], wantShielded)
	}

	_, err = c.SendClaim(context.Background(), SendClaimRequest{
		Address:      "tmExampleAddr",
		ReceiverType: zcash.ReceiverP2PKH,
		AmountZat:    5_000_000,
		MemoHex:      memoHex,
	})
	if err != nil {
		t.Fatalf("SendClaim transparent: %v", err)
	}
	wantTransparent := []string{"--chain", "testnet", "--server", "https://testnet.zec.rocks:443", "--data-dir", "/data/zingo", "--waitsync", "quicksend", "tmExampleAddr", "5000000"}
	if !slices.Equal(recordedArgs[1], wantTransparent) {
		t.Fatalf("transparent args = %v, want %v", recordedArgs[1], wantTransparent)
	}

	// Verify GetOperationStatus & GetOperationResult lifecycle.
	st, err := c.GetOperationStatus(context.Background(), opid)
	if err != nil || st.Status != OpStatusSuccess || st.TxID != testZingoTxID {
		t.Fatalf("GetOperationStatus = %+v, err=%v", st, err)
	}
	res, err := c.GetOperationResult(context.Background(), opid)
	if err != nil || res.Status != OpStatusSuccess || res.TxID != testZingoTxID {
		t.Fatalf("GetOperationResult = %+v, err=%v", res, err)
	}

	// Restart-safe recovery: synthetic opid with valid txid still resolves to success on a fresh client.
	fresh, _ := NewZingoClient(testZingoConfig())
	rec, err := fresh.GetOperationStatus(context.Background(), "zingo:"+testZingoTxID2)
	if err != nil || rec.Status != OpStatusSuccess || rec.TxID != testZingoTxID2 {
		t.Fatalf("restart-safe GetOperationStatus = %+v, err=%v", rec, err)
	}
	notFound, err := fresh.GetOperationStatus(context.Background(), "zingo:not-a-txid")
	if err != nil || notFound.Status != OpStatusNotFound {
		t.Fatalf("expected not_found for malformed synthetic opid, got %+v, err=%v", notFound, err)
	}
}

func TestZingoClient_SendClaim_ErrorClassification(t *testing.T) {
	t.Parallel()

	// Context cancellation => ambiguous submission.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cAmb, _ := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, _ []string) ([]byte, []byte, error) {
		return nil, []byte("killed"), errors.New("signal: killed")
	}))
	if _, err := cAmb.SendClaim(canceledCtx, SendClaimRequest{Address: testZingoUA, ReceiverType: zcash.ReceiverOrchard, AmountZat: 1000}); !IsAmbiguousError(err) {
		t.Fatalf("expected ambiguous error on canceled ctx, got %v", err)
	}

	// Insufficient funds => transient.
	cInsuf, _ := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, _ []string) ([]byte, []byte, error) {
		return nil, []byte("Error: insufficient spendable balance"), errors.New("exit status 1")
	}))
	if _, err := cInsuf.SendClaim(context.Background(), SendClaimRequest{Address: testZingoUA, ReceiverType: zcash.ReceiverOrchard, AmountZat: 1000}); !IsTransientInsufficientFunds(err) {
		t.Fatalf("expected transient insufficient funds error, got %v", err)
	}

	// Unknown rejection => permanent.
	cPerm, _ := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, _ []string) ([]byte, []byte, error) {
		return nil, []byte("Error: invalid recipient address"), errors.New("exit status 1")
	}))
	if _, err := cPerm.SendClaim(context.Background(), SendClaimRequest{Address: testZingoUA, ReceiverType: zcash.ReceiverOrchard, AmountZat: 1000}); !IsPermanentRejection(err) {
		t.Fatalf("expected permanent rejection error, got %v", err)
	}
}

func TestZingoClient_SplitNotes(t *testing.T) {
	t.Parallel()

	var gotPayload string
	c, err := NewZingoClient(testZingoConfig(), WithZingoExec(func(_ context.Context, _ string, args []string) ([]byte, []byte, error) {
		if slices.Contains(args, "addresses") {
			return []byte(`[{"account":0,"address_index":0,"has_orchard":true,"has_sapling":false,"has_transparent":false,"encoded_address":"` + testZingoUA + `"}]`), nil, nil
		}
		if slices.Contains(args, "quicksend") {
			gotPayload = args[len(args)-1]
			return []byte(`{"txids":["` + testZingoTxID + `"],"transmissions":[]}`), nil, nil
		}
		return nil, nil, errors.New("unexpected command")
	}))
	if err != nil {
		t.Fatalf("NewZingoClient: %v", err)
	}

	opid, err := c.SplitNotes(context.Background(), 20_025_000, 3)
	if err != nil {
		t.Fatalf("SplitNotes: %v", err)
	}
	if opid != "zingo:"+testZingoTxID {
		t.Fatalf("opid = %q", opid)
	}

	var entries []struct {
		Address string `json:"address"`
		Amount  int64  `json:"amount"`
	}
	if err := json.Unmarshal([]byte(gotPayload), &entries); err != nil {
		t.Fatalf("unmarshal split payload %q: %v", gotPayload, err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3", len(entries))
	}
	for _, e := range entries {
		if e.Address != testZingoUA || e.Amount != 20_025_000 {
			t.Fatalf("unexpected split entry: %+v", e)
		}
	}
}
