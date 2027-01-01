package wallet

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

const (
	// DustThresholdZat is the minimum note value (25,000 zat) below which notes
	// are treated as dust and excluded from ready note counts.
	DustThresholdZat int64 = 25_000

	OpStatusQueued    = "queued"
	OpStatusExecuting = "executing"
	OpStatusSuccess   = "success"
	OpStatusFailed    = "failed"
	OpStatusNotFound  = "not_found"

	PrivacyFull                    = "FullPrivacy"
	PrivacyAllowRevealedAmounts    = "AllowRevealedAmounts"
	PrivacyAllowRevealedRecipients = "AllowRevealedRecipients"
)

var (
	// ErrTransientInsufficientFunds indicates a temporary lack of spendable
	// confirmed notes (insufficient funds, note locked, or waiting for change).
	ErrTransientInsufficientFunds = errors.New("transient insufficient spendable funds")

	// ErrUnconfirmedChange indicates funds exist as unconfirmed change.
	ErrUnconfirmedChange = errors.New("unconfirmed change pending")

	// ErrPermanentRejection indicates the node/wallet definitively rejected the
	// request or operation (never retry with weaker privacy policy).
	ErrPermanentRejection = errors.New("permanent wallet rejection")

	// ErrAmbiguousSubmission indicates an HTTP/transport/timeout error during
	// z_sendmany where the wallet may or may not have queued the operation.
	ErrAmbiguousSubmission = errors.New("ambiguous RPC submission result")

	// ErrOperationNotFound indicates an opid is unknown to the wallet.
	ErrOperationNotFound = errors.New("operation not found")

	// ErrNodeUnsynced indicates the Zcash node/wallet is not synced.
	ErrNodeUnsynced = errors.New("zcash node unsynced")

	// ErrWrongNetwork indicates zebrad is not running on testnet ("test").
	ErrWrongNetwork = errors.New("zcash node is not on testnet")
)

type AddressValidationResult struct {
	Valid       bool
	Address     string
	AddressType string
}

type NodeChainInfo struct {
	Chain          string
	ChainTipHeight int64
	TipTimeUnix    int64
}

type WalletBalanceInfo struct {
	SyncedHeight   int64
	SpendableZat   int64
	UnconfirmedZat int64
	ReadyNoteCount int
}

type SendClaimRequest struct {
	Address      string
	ReceiverType zcash.ReceiverType
	AmountZat    int64
	MemoHex      string
}

type OperationStatus struct {
	OpID      string
	Status    string
	TxID      string
	Error     string
	ErrorCode int
}

type WalletClient interface {
	ValidateAddress(ctx context.Context, addr string) (AddressValidationResult, error)
	GetNodeStatus(ctx context.Context) (NodeChainInfo, error)
	GetWalletStatus(ctx context.Context, minNoteZat int64) (WalletBalanceInfo, error)
	SendClaim(ctx context.Context, req SendClaimRequest) (opid string, err error)
	GetOperationStatus(ctx context.Context, opid string) (OperationStatus, error)
	GetOperationResult(ctx context.Context, opid string) (OperationStatus, error)
	SplitNotes(ctx context.Context, noteAmountZat int64, count int) (opid string, err error)
}

// PrivacyPolicyForReceiver returns the strict minimal zallet privacyPolicy for
// the given paid receiver type. It must never be auto-escalated on error.
func PrivacyPolicyForReceiver(rt zcash.ReceiverType) (string, error) {
	switch rt {
	case zcash.ReceiverOrchard:
		return PrivacyFull, nil
	case zcash.ReceiverSapling:
		return PrivacyAllowRevealedAmounts, nil
	case zcash.ReceiverP2PKH, zcash.ReceiverP2SH:
		return PrivacyAllowRevealedRecipients, nil
	default:
		return "", fmt.Errorf("%w: unsupported receiver type %q", ErrPermanentRejection, rt)
	}
}

// ClassifyOperationError classifies a Zcash wallet RPC or operation error string
// into transient insufficient-funds/note-locked vs permanent rejection.
func ClassifyOperationError(msg string) error {
	lower := strings.ToLower(msg)
	transientPatterns := []string{
		"insufficient",
		"not enough",
		"no spendable",
		"note locked",
		"locked",
		"unconfirmed",
		"wait for confirmation",
		"could not find any non-coinbase",
		"no funds",
		"change is not yet available",
	}
	for _, pat := range transientPatterns {
		if strings.Contains(lower, pat) {
			if strings.Contains(lower, "unconfirmed") || strings.Contains(lower, "change") || strings.Contains(lower, "confirmation") {
				return fmt.Errorf("%w: %s", ErrTransientInsufficientFunds, msg)
			}
			return fmt.Errorf("%w: %s", ErrTransientInsufficientFunds, msg)
		}
	}
	return fmt.Errorf("%w: %s", ErrPermanentRejection, msg)
}

// IsTransientInsufficientFunds reports whether err indicates a temporary lack
// of spendable confirmed notes or locked notes.
func IsTransientInsufficientFunds(err error) bool {
	return errors.Is(err, ErrTransientInsufficientFunds) || errors.Is(err, ErrUnconfirmedChange)
}

// IsPermanentRejection reports whether err is a definitive wallet rejection.
func IsPermanentRejection(err error) bool {
	return errors.Is(err, ErrPermanentRejection)
}

// IsAmbiguousError reports whether err represents an ambiguous submission outcome.
func IsAmbiguousError(err error) bool {
	return errors.Is(err, ErrAmbiguousSubmission)
}
