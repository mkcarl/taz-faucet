package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

type reconcileActionResult struct {
	OK      bool   `json:"ok"`
	Action  string `json:"action"`
	ClaimID string `json:"claimId"`
	Status  string `json:"status"`
	TxID    string `json:"txid,omitempty"`
	OpID    string `json:"opid,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Note    string `json:"note,omitempty"`
}

func runReconcile(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("reconcile requires a subcommand: list, mark-sent, or mark-failed")
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		return runReconcileList(ctx, subArgs, getenv, stdout, stderr)
	case "mark-sent":
		return runReconcileMarkSent(ctx, subArgs, getenv, stdout, stderr)
	case "mark-failed":
		return runReconcileMarkFailed(ctx, subArgs, getenv, stdout, stderr)
	default:
		return fmt.Errorf("unknown reconcile subcommand %q: must be list, mark-sent, or mark-failed", sub)
	}
}

func openExistingStoreForReconcile(ctx context.Context, getenv func(string) string) (*storage.SQLiteStore, error) {
	cfg, err := config.LoadForReconcile(getenv)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(cfg.DBPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("database %q does not exist", cfg.DBPath)
		}
		return nil, fmt.Errorf("stat database %q: %w", cfg.DBPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("database %q is a directory", cfg.DBPath)
	}
	store, err := storage.OpenSQLite(ctx, cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open database %q: %w", cfg.DBPath, err)
	}
	return store, nil
}

func runReconcileList(ctx context.Context, args []string, getenv func(string) string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("reconcile list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var status string
	var limit int
	fs.StringVar(&status, "status", storage.ClaimStatusManualReview, "status filter (manual_review, sending, queued, sent, failed, all)")
	fs.IntVar(&limit, "limit", 100, "maximum number of claims to list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("reconcile list does not accept positional arguments: %v", fs.Args())
	}

	status = strings.TrimSpace(status)
	switch status {
	case storage.ClaimStatusManualReview,
		storage.ClaimStatusSending,
		storage.ClaimStatusQueued,
		storage.ClaimStatusSent,
		storage.ClaimStatusFailed,
		"all":
	default:
		return fmt.Errorf("invalid --status %q: must be manual_review, sending, queued, sent, failed, or all", status)
	}
	if limit <= 0 {
		return errors.New("--limit must be > 0")
	}

	store, err := openExistingStoreForReconcile(ctx, getenv)
	if err != nil {
		return err
	}
	defer func() {
		_ = store.Close()
	}()

	claims, err := store.ListClaims(ctx, status, limit)
	if err != nil {
		return err
	}
	if claims == nil {
		claims = []storage.Claim{}
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(claims)
}

func runReconcileMarkSent(ctx context.Context, args []string, getenv func(string) string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("reconcile mark-sent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var claimID, txid, opid, note string
	fs.StringVar(&claimID, "id", "", "claim ID to mark as sent")
	fs.StringVar(&txid, "txid", "", "on-chain transaction ID")
	fs.StringVar(&opid, "opid", "", "optional wallet operation ID")
	fs.StringVar(&note, "note", "", "optional reconciliation audit note")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("reconcile mark-sent does not accept positional arguments: %v", fs.Args())
	}

	claimID = strings.TrimSpace(claimID)
	txid = strings.TrimSpace(txid)
	opid = strings.TrimSpace(opid)
	note = strings.TrimSpace(note)
	if claimID == "" {
		return errors.New("reconcile mark-sent requires --id <claim_id>")
	}
	if txid == "" {
		return errors.New("reconcile mark-sent requires --txid <txid>")
	}

	store, err := openExistingStoreForReconcile(ctx, getenv)
	if err != nil {
		return err
	}
	defer func() {
		_ = store.Close()
	}()

	now := time.Now().Unix()
	if err := store.ReconcileMarkSent(ctx, claimID, txid, opid, note, now); err != nil {
		return err
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(reconcileActionResult{
		OK:      true,
		Action:  "mark-sent",
		ClaimID: claimID,
		Status:  storage.ClaimStatusSent,
		TxID:    txid,
		OpID:    opid,
		Note:    note,
	})
}

func runReconcileMarkFailed(ctx context.Context, args []string, getenv func(string) string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("reconcile mark-failed", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var claimID, reason, note string
	fs.StringVar(&claimID, "id", "", "claim ID to mark as failed")
	fs.StringVar(&reason, "reason", "", "failure reason")
	fs.StringVar(&note, "note", "", "optional reconciliation audit note")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("reconcile mark-failed does not accept positional arguments: %v", fs.Args())
	}

	claimID = strings.TrimSpace(claimID)
	reason = strings.TrimSpace(reason)
	note = strings.TrimSpace(note)
	if claimID == "" {
		return errors.New("reconcile mark-failed requires --id <claim_id>")
	}
	if reason == "" {
		return errors.New("reconcile mark-failed requires --reason <reason>")
	}

	store, err := openExistingStoreForReconcile(ctx, getenv)
	if err != nil {
		return err
	}
	defer func() {
		_ = store.Close()
	}()

	now := time.Now().Unix()
	if err := store.ReconcileMarkFailed(ctx, claimID, reason, note, now); err != nil {
		return err
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(reconcileActionResult{
		OK:      true,
		Action:  "mark-failed",
		ClaimID: claimID,
		Status:  storage.ClaimStatusFailed,
		Reason:  reason,
		Note:    note,
	})
}
