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

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

type backupOutput struct {
	SourceDB  string `json:"sourceDb"`
	OutPath   string `json:"outPath"`
	SizeBytes int64  `json:"sizeBytes"`
}

func runBackup(ctx context.Context, args []string, getenv func(string) string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath string
	fs.StringVar(&outPath, "out", "", "destination path for SQLite snapshot")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("backup does not accept positional arguments: %v", fs.Args())
	}
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return errors.New("backup requires --out <dest_path>")
	}

	cfg, err := config.LoadForBackup(getenv)
	if err != nil {
		return err
	}

	srcInfo, err := os.Stat(cfg.DBPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("source database %q does not exist", cfg.DBPath)
		}
		return fmt.Errorf("stat source database %q: %w", cfg.DBPath, err)
	}
	if srcInfo.IsDir() {
		return fmt.Errorf("source database %q is a directory", cfg.DBPath)
	}

	if err := storage.BackupDatabase(ctx, cfg.DBPath, outPath); err != nil {
		return err
	}

	outInfo, err := os.Stat(outPath)
	if err != nil {
		return fmt.Errorf("verify backup output %q: %w", outPath, err)
	}
	if outInfo.Size() == 0 {
		return fmt.Errorf("backup output %q is empty", outPath)
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(backupOutput{
		SourceDB:  cfg.DBPath,
		OutPath:   outPath,
		SizeBytes: outInfo.Size(),
	})
}
