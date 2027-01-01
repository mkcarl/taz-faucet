package wallet

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

func defaultTestConfig() config.Config {
	return config.Config{
		WalletDriver:          config.WalletDriverMock,
		MockInitialBalanceZat: 10 * config.ZatPerTAZ,
		MockUnconfirmedZat:    0,
		MockReadyNotes:        10,
		MockSendDelayMS:       0,
		MockChainHeight:       3000000,
		MockTipAgeSeconds:     5,
	}
}

func TestMockWallet_SendLifecycleAndNoteLocking(t *testing.T) {
	ctx := context.Background()
	w := NewMockWallet(defaultTestConfig())

	st, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatalf("GetWalletStatus: %v", err)
	}
	if st.SpendableZat != 10*config.ZatPerTAZ || st.ReadyNoteCount != 10 {
		t.Fatalf("unexpected initial wallet status: %+v", st)
	}

	opid, err := w.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1example",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
		MemoHex:      "deadbeef",
	})
	if err != nil {
		t.Fatalf("SendClaim: %v", err)
	}
	if opid == "" {
		t.Fatal("expected non-empty opid")
	}

	// 1 note of 1 TAZ was locked: 9 TAZ spendable, 9 ready notes, 0.89975 TAZ unconfirmed change.
	afterSend, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatalf("GetWalletStatus after send: %v", err)
	}
	if afterSend.ReadyNoteCount != 9 {
		t.Fatalf("ReadyNoteCount = %d, want 9", afterSend.ReadyNoteCount)
	}
	if afterSend.UnconfirmedZat != config.ZatPerTAZ-10_000_000-DustThresholdZat {
		t.Fatalf("UnconfirmedZat = %d, want %d", afterSend.UnconfirmedZat, config.ZatPerTAZ-10_000_000-DustThresholdZat)
	}

	opSt, err := w.GetOperationStatus(ctx, opid)
	if err != nil {
		t.Fatalf("GetOperationStatus: %v", err)
	}
	if opSt.Status != OpStatusSuccess || opSt.TxID == "" {
		t.Fatalf("unexpected op status: %+v", opSt)
	}

	opRes, err := w.GetOperationResult(ctx, opid)
	if err != nil {
		t.Fatalf("GetOperationResult: %v", err)
	}
	if opRes.TxID != opSt.TxID {
		t.Fatalf("GetOperationResult txid = %s, want %s", opRes.TxID, opSt.TxID)
	}

	// Confirm pending change -> becomes a confirmed note.
	w.ConfirmPending()
	confirmed, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.UnconfirmedZat != 0 || confirmed.ReadyNoteCount != 10 {
		t.Fatalf("unexpected status after ConfirmPending: %+v", confirmed)
	}
}

func TestMockWallet_SplitNotesAndDustExclusion(t *testing.T) {
	ctx := context.Background()
	cfg := defaultTestConfig()
	cfg.MockInitialBalanceZat = 2 * config.ZatPerTAZ
	cfg.MockReadyNotes = 0 // small chunks below ready threshold
	w := NewMockWallet(cfg)

	st, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatal(err)
	}
	if st.SpendableZat != 2*config.ZatPerTAZ || st.ReadyNoteCount != 0 {
		t.Fatalf("expected 2 TAZ spendable and 0 ready notes, got %+v", st)
	}

	opid, err := w.SplitNotes(ctx, 20_025_000, 5)
	if err != nil {
		t.Fatalf("SplitNotes: %v", err)
	}
	res, err := w.GetOperationResult(ctx, opid)
	if err != nil {
		t.Fatalf("GetOperationResult: %v", err)
	}
	if res.Status != OpStatusSuccess {
		t.Fatalf("split op status = %s", res.Status)
	}

	after, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatal(err)
	}
	if after.ReadyNoteCount != 5 {
		t.Fatalf("ReadyNoteCount after split = %d, want 5", after.ReadyNoteCount)
	}
}

func TestMockWallet_FaultModesAndHooks(t *testing.T) {
	ctx := context.Background()

	// 1. pre_send fault
	cfg := defaultTestConfig()
	cfg.MockFaultMode = string(FaultPreSend)
	w := NewMockWallet(cfg)
	if _, err := w.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1x",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	}); !IsPermanentRejection(err) {
		t.Fatalf("expected permanent error for pre_send, got %v", err)
	}
	if w.OperationCount() != 0 {
		t.Fatalf("expected 0 operations on pre_send fault, got %d", w.OperationCount())
	}

	// 2. post_opid_pre_persist fault: operation IS created in wallet even though SendClaim returns error
	w.SetFaultMode(string(FaultPostOpIDPrePersist))
	_, err := w.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1x",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	})
	if !IsAmbiguousError(err) {
		t.Fatalf("expected ambiguous error for post_opid_pre_persist, got %v", err)
	}
	if w.OperationCount() != 1 {
		t.Fatalf("expected 1 operation created on post_opid_pre_persist, got %d", w.OperationCount())
	}

	// 3. Custom SetFaultHook on post_success_pre_commit and post_commit_pre_opresult
	w.SetFaultMode("")
	hookErr := errors.New("simulated crash")
	w.SetFaultHook(FaultPostSuccessPreCommit, func() error { return hookErr })
	if _, err := w.GetOperationStatus(ctx, "opid-mock-000001"); !errors.Is(err, hookErr) {
		t.Fatalf("expected hookErr on GetOperationStatus, got %v", err)
	}
	w.SetFaultHook(FaultPostSuccessPreCommit, nil)

	w.SetFaultHook(FaultPostCommitPreOpResult, func() error { return hookErr })
	if _, err := w.GetOperationResult(ctx, "opid-mock-000001"); !errors.Is(err, hookErr) {
		t.Fatalf("expected hookErr on GetOperationResult, got %v", err)
	}
	w.SetFaultHook(FaultPostCommitPreOpResult, nil)

	// 4. unconfirmed_change, insufficient_funds, node_unsynced
	w.SetFaultMode(string(FaultUnconfirmedChange))
	stUnconf, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil || stUnconf.SpendableZat != 0 || stUnconf.UnconfirmedZat == 0 {
		t.Fatalf("unexpected unconfirmed_change wallet status: %+v, err=%v", stUnconf, err)
	}
	if _, err := w.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1x",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	}); !IsTransientInsufficientFunds(err) {
		t.Fatalf("expected transient error for unconfirmed_change, got %v", err)
	}

	w.SetFaultMode(string(FaultInsufficientFunds))
	if _, err := w.SendClaim(ctx, SendClaimRequest{
		Address:      "utest1x",
		ReceiverType: zcash.ReceiverOrchard,
		AmountZat:    10_000_000,
	}); !IsTransientInsufficientFunds(err) {
		t.Fatalf("expected transient error for insufficient_funds, got %v", err)
	}

	w.SetFaultMode(string(FaultNodeUnsynced))
	nodeInfo, err := w.GetNodeStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	walInfo, err := w.GetWalletStatus(ctx, 20_025_000)
	if err != nil {
		t.Fatal(err)
	}
	if walInfo.SyncedHeight >= nodeInfo.ChainTipHeight-2 {
		t.Fatalf("expected unsynced height (< %d), got %d", nodeInfo.ChainTipHeight-2, walInfo.SyncedHeight)
	}
}

func TestMockWallet_ConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	cfg := defaultTestConfig()
	cfg.MockReadyNotes = 20
	cfg.MockInitialBalanceZat = 20 * config.ZatPerTAZ
	w := NewMockWallet(cfg)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			opid, err := w.SendClaim(ctx, SendClaimRequest{
				Address:      "utest1concurrent",
				ReceiverType: zcash.ReceiverOrchard,
				AmountZat:    10_000_000,
			})
			if err != nil {
				t.Errorf("concurrent SendClaim failed: %v", err)
				return
			}
			if _, err := w.GetOperationResult(ctx, opid); err != nil {
				t.Errorf("concurrent GetOperationResult failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if w.OperationCount() != 10 {
		t.Fatalf("OperationCount = %d, want 10", w.OperationCount())
	}
}
