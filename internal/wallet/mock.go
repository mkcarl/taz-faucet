package wallet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

type FaultStage string

const (
	FaultNone                  FaultStage = ""
	FaultPreSend               FaultStage = "pre_send"
	FaultPostOpIDPrePersist    FaultStage = "post_opid_pre_persist"
	FaultPostSuccessPreCommit  FaultStage = "post_success_pre_commit"
	FaultPostCommitPreOpResult FaultStage = "post_commit_pre_opresult"
	FaultUnconfirmedChange     FaultStage = "unconfirmed_change"
	FaultInsufficientFunds     FaultStage = "insufficient_funds"
	FaultNodeUnsynced          FaultStage = "node_unsynced"
)

type mockOp struct {
	id         string
	status     string
	txid       string
	errMsg     string
	readyAt    time.Time
	isSplit    bool
	splitSize  int64
	splitCount int
	splitDone  bool
}

// MockWallet is a thread-safe in-memory WalletClient with configurable balances,
// note pool, latency, and crash/fault injection hooks.
type MockWallet struct {
	mu             sync.Mutex
	notes          []int64
	unconfirmedZat int64
	sendDelay      time.Duration
	chainHeight    int64
	syncedHeight   int64
	tipTimeUnix    int64
	tipAge         time.Duration
	faultMode      FaultStage
	faultHooks     map[FaultStage]func() error
	ops            map[string]*mockOp
	opSeq          int64
	lastSendReq    *SendClaimRequest
}

// NewMockWallet creates a MockWallet initialized from Config.
func NewMockWallet(cfg config.Config) *MockWallet {
	now := time.Now().Unix()
	tipAge := time.Duration(cfg.MockTipAgeSeconds) * time.Second
	m := &MockWallet{
		sendDelay:   time.Duration(cfg.MockSendDelayMS) * time.Millisecond,
		chainHeight: cfg.MockChainHeight,
		tipTimeUnix: now - cfg.MockTipAgeSeconds,
		tipAge:      tipAge,
		faultMode:   FaultStage(cfg.MockFaultMode),
		faultHooks:  make(map[FaultStage]func() error),
		ops:         make(map[string]*mockOp),
	}
	if m.faultMode == FaultNodeUnsynced {
		m.syncedHeight = max(0, cfg.MockChainHeight-10)
	} else {
		m.syncedHeight = cfg.MockChainHeight
	}
	m.setBalancesLocked(cfg.MockInitialBalanceZat, cfg.MockUnconfirmedZat, cfg.MockReadyNotes)
	return m
}

func (m *MockWallet) setBalancesLocked(spendableZat, unconfirmedZat int64, readyNotes int) {
	m.unconfirmedZat = unconfirmedZat
	m.notes = nil
	if spendableZat <= 0 {
		return
	}
	if readyNotes <= 0 {
		// Represent spendable balance as sub-dust/small chunks so ready note count stays 0.
		rem := spendableZat
		chunk := DustThresholdZat - 1
		for rem > 0 {
			take := min(rem, chunk)
			m.notes = append(m.notes, take)
			rem -= take
		}
		return
	}
	perNote := spendableZat / int64(readyNotes)
	rem := spendableZat % int64(readyNotes)
	m.notes = make([]int64, readyNotes)
	for i := 0; i < readyNotes; i++ {
		m.notes[i] = perNote
		if i == 0 {
			m.notes[i] += rem
		}
	}
}

// SetBalances resets confirmed notes and unconfirmed balance.
func (m *MockWallet) SetBalances(spendableZat, unconfirmedZat int64, readyNotes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setBalancesLocked(spendableZat, unconfirmedZat, readyNotes)
}

// SetChainState configures chain height, wallet synced height, and tip timestamp.
func (m *MockWallet) SetChainState(chainHeight, syncedHeight, tipTimeUnix int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.chainHeight = chainHeight
	m.syncedHeight = syncedHeight
	m.tipTimeUnix = tipTimeUnix
	m.tipAge = -1 // use explicit tipTimeUnix
}

// SetFaultMode updates the active MOCK_FAULT_MODE.
func (m *MockWallet) SetFaultMode(mode string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.faultMode = FaultStage(mode)
	if m.faultMode == FaultNodeUnsynced {
		m.syncedHeight = max(0, m.chainHeight-10)
	} else {
		m.syncedHeight = m.chainHeight
	}
}

// SetFaultHook registers a callback for the given FaultStage. Passing nil removes it.
func (m *MockWallet) SetFaultHook(stage FaultStage, fn func() error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		delete(m.faultHooks, stage)
		return
	}
	m.faultHooks[stage] = fn
}

// RunFaultHook executes a registered fault hook for stage (if any) without holding m.mu.
func (m *MockWallet) RunFaultHook(stage FaultStage) error {
	m.mu.Lock()
	fn := m.faultHooks[stage]
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

// ConfirmPending converts unconfirmed change into a confirmed note.
func (m *MockWallet) ConfirmPending() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unconfirmedZat > 0 {
		m.notes = append(m.notes, m.unconfirmedZat)
		m.unconfirmedZat = 0
	}
}

// OperationCount returns the total number of created operations.
func (m *MockWallet) OperationCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int(m.opSeq)
}

// LastSendRequest returns a copy of the most recent SendClaimRequest if any.
func (m *MockWallet) LastSendRequest() (SendClaimRequest, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastSendReq == nil {
		return SendClaimRequest{}, false
	}
	return *m.lastSendReq, true
}

func (m *MockWallet) ValidateAddress(ctx context.Context, addr string) (AddressValidationResult, error) {
	if err := ctx.Err(); err != nil {
		return AddressValidationResult{}, err
	}
	parsed, err := zcash.ValidateTestnetAddress(addr)
	if err != nil {
		return AddressValidationResult{Valid: false, Address: addr}, nil
	}
	return AddressValidationResult{
		Valid:       true,
		Address:     parsed.Normalized,
		AddressType: string(parsed.PaidReceiverType),
	}, nil
}

func (m *MockWallet) GetNodeStatus(ctx context.Context) (NodeChainInfo, error) {
	if err := ctx.Err(); err != nil {
		return NodeChainInfo{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tipTime := m.tipTimeUnix
	if m.tipAge >= 0 {
		tipTime = time.Now().Add(-m.tipAge).Unix()
	}
	return NodeChainInfo{
		Chain:          "test",
		ChainTipHeight: m.chainHeight,
		TipTimeUnix:    tipTime,
	}, nil
}

func (m *MockWallet) GetWalletStatus(ctx context.Context, minNoteZat int64) (WalletBalanceInfo, error) {
	if err := ctx.Err(); err != nil {
		return WalletBalanceInfo{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	syncedHeight := m.syncedHeight
	if m.faultMode == FaultNodeUnsynced {
		syncedHeight = max(0, m.chainHeight-10)
	}
	if m.faultMode == FaultUnconfirmedChange {
		unconf := m.unconfirmedZat
		if unconf == 0 {
			unconf = config.ZatPerTAZ
		}
		return WalletBalanceInfo{
			SyncedHeight:   syncedHeight,
			SpendableZat:   0,
			UnconfirmedZat: unconf,
			ReadyNoteCount: 0,
		}, nil
	}
	if m.faultMode == FaultInsufficientFunds {
		return WalletBalanceInfo{
			SyncedHeight:   syncedHeight,
			SpendableZat:   0,
			UnconfirmedZat: 0,
			ReadyNoteCount: 0,
		}, nil
	}

	var spendable int64
	var ready int
	for _, n := range m.notes {
		spendable += n
		if n >= DustThresholdZat && n >= minNoteZat {
			ready++
		}
	}
	return WalletBalanceInfo{
		SyncedHeight:   syncedHeight,
		SpendableZat:   spendable,
		UnconfirmedZat: m.unconfirmedZat,
		ReadyNoteCount: ready,
	}, nil
}

func (m *MockWallet) SendClaim(ctx context.Context, req SendClaimRequest) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if req.AmountZat <= 0 {
		return "", fmt.Errorf("%w: amount must be positive", ErrPermanentRejection)
	}
	if _, err := PrivacyPolicyForReceiver(req.ReceiverType); err != nil {
		return "", err
	}

	if err := m.RunFaultHook(FaultPreSend); err != nil {
		return "", err
	}

	m.mu.Lock()
	if m.faultMode == FaultPreSend {
		m.mu.Unlock()
		return "", fmt.Errorf("%w: injected pre_send fault", ErrPermanentRejection)
	}
	if m.faultMode == FaultUnconfirmedChange {
		m.mu.Unlock()
		return "", fmt.Errorf("%w: waiting for unconfirmed change", ErrTransientInsufficientFunds)
	}
	if m.faultMode == FaultInsufficientFunds {
		m.mu.Unlock()
		return "", fmt.Errorf("%w: insufficient funds", ErrTransientInsufficientFunds)
	}
	delay := m.sendDelay
	m.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", fmt.Errorf("%w: %v", ErrAmbiguousSubmission, ctx.Err())
		case <-timer.C:
		}
	}

	m.mu.Lock()
	required := req.AmountZat + DustThresholdZat
	var spendable int64
	for _, n := range m.notes {
		spendable += n
	}
	if spendable < required {
		unconf := m.unconfirmedZat
		m.mu.Unlock()
		if spendable+unconf >= required {
			return "", fmt.Errorf("%w: unconfirmed change pending", ErrTransientInsufficientFunds)
		}
		return "", fmt.Errorf("%w: spendable %d < required %d", ErrTransientInsufficientFunds, spendable, required)
	}

	// Lock/consume smallest sufficient notes first (deterministic note locking).
	sort.Slice(m.notes, func(i, j int) bool { return m.notes[i] < m.notes[j] })
	var selected int64
	consumed := make([]bool, len(m.notes))
	// Prefer a single note >= required if available.
	singleIdx := -1
	for i, n := range m.notes {
		if n >= required {
			singleIdx = i
			break
		}
	}
	if singleIdx >= 0 {
		selected = m.notes[singleIdx]
		consumed[singleIdx] = true
	} else {
		for i := len(m.notes) - 1; i >= 0 && selected < required; i-- {
			selected += m.notes[i]
			consumed[i] = true
		}
	}
	remaining := make([]int64, 0, len(m.notes))
	for i, n := range m.notes {
		if !consumed[i] {
			remaining = append(remaining, n)
		}
	}
	m.notes = remaining
	if change := selected - required; change > 0 {
		m.unconfirmedZat += change
	}

	m.opSeq++
	opid := fmt.Sprintf("opid-mock-%06d", m.opSeq)
	txSum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", opid, req.Address, req.AmountZat)))
	reqCopy := req
	m.lastSendReq = &reqCopy
	m.ops[opid] = &mockOp{
		id:      opid,
		status:  OpStatusExecuting,
		txid:    hex.EncodeToString(txSum[:]),
		readyAt: time.Now(),
	}
	postOpHook := m.faultHooks[FaultPostOpIDPrePersist]
	faultMode := m.faultMode
	m.mu.Unlock()

	if postOpHook != nil {
		if err := postOpHook(); err != nil {
			return "", err
		}
	} else if faultMode == FaultPostOpIDPrePersist {
		return "", fmt.Errorf("%w: injected post_opid_pre_persist fault", ErrAmbiguousSubmission)
	}

	return opid, nil
}

func (m *MockWallet) SplitNotes(ctx context.Context, noteAmountZat int64, count int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if noteAmountZat <= 0 || count < 2 {
		return "", fmt.Errorf("%w: invalid split parameters", ErrPermanentRejection)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	required := int64(count)*noteAmountZat + DustThresholdZat
	var spendable int64
	for _, n := range m.notes {
		spendable += n
	}
	if spendable < required {
		return "", fmt.Errorf("%w: insufficient funds to split (%d < %d)", ErrTransientInsufficientFunds, spendable, required)
	}

	// Deduct required from notes; change moves to unconfirmed, new split notes become
	// confirmed once the split operation reaches success.
	rem := spendable - required
	m.notes = nil
	if rem > 0 {
		m.unconfirmedZat += rem
	}

	m.opSeq++
	opid := fmt.Sprintf("opid-split-%06d", m.opSeq)
	txSum := sha256.Sum256([]byte(fmt.Sprintf("%s:split:%d:%d", opid, noteAmountZat, count)))
	m.ops[opid] = &mockOp{
		id:         opid,
		status:     OpStatusExecuting,
		txid:       hex.EncodeToString(txSum[:]),
		readyAt:    time.Now(),
		isSplit:    true,
		splitSize:  noteAmountZat,
		splitCount: count,
	}
	return opid, nil
}

func (m *MockWallet) GetOperationStatus(ctx context.Context, opid string) (OperationStatus, error) {
	if err := ctx.Err(); err != nil {
		return OperationStatus{}, err
	}

	m.mu.Lock()
	op, ok := m.ops[opid]
	if !ok {
		m.mu.Unlock()
		return OperationStatus{OpID: opid, Status: OpStatusNotFound}, nil
	}
	if op.status == OpStatusExecuting && !time.Now().Before(op.readyAt) {
		op.status = OpStatusSuccess
		if op.isSplit && !op.splitDone {
			op.splitDone = true
			for i := 0; i < op.splitCount; i++ {
				m.notes = append(m.notes, op.splitSize)
			}
		}
	}
	st := OperationStatus{
		OpID:   op.id,
		Status: op.status,
		TxID:   op.txid,
		Error:  op.errMsg,
	}
	hook := m.faultHooks[FaultPostSuccessPreCommit]
	faultMode := m.faultMode
	m.mu.Unlock()

	if st.Status == OpStatusSuccess {
		if hook != nil {
			if err := hook(); err != nil {
				return OperationStatus{}, err
			}
		} else if faultMode == FaultPostSuccessPreCommit {
			return OperationStatus{}, errors.New("injected post_success_pre_commit fault")
		}
	}

	return st, nil
}

func (m *MockWallet) GetOperationResult(ctx context.Context, opid string) (OperationStatus, error) {
	if err := ctx.Err(); err != nil {
		return OperationStatus{}, err
	}
	if err := m.RunFaultHook(FaultPostCommitPreOpResult); err != nil {
		return OperationStatus{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.faultMode == FaultPostCommitPreOpResult {
		return OperationStatus{}, errors.New("injected post_commit_pre_opresult fault")
	}

	op, ok := m.ops[opid]
	if !ok {
		return OperationStatus{OpID: opid, Status: OpStatusNotFound}, nil
	}
	if op.status == OpStatusExecuting && !time.Now().Before(op.readyAt) {
		op.status = OpStatusSuccess
		if op.isSplit && !op.splitDone {
			op.splitDone = true
			for i := 0; i < op.splitCount; i++ {
				m.notes = append(m.notes, op.splitSize)
			}
		}
	}
	st := OperationStatus{
		OpID:   op.id,
		Status: op.status,
		TxID:   op.txid,
		Error:  op.errMsg,
	}
	delete(m.ops, opid)
	return st, nil
}
