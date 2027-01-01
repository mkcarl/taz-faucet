package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/alerts"
	"github.com/taz-faucet/taz-faucet/internal/api"
	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/metrics"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
	"github.com/taz-faucet/taz-faucet/internal/worker"
	"github.com/taz-faucet/taz-faucet/internal/zcash"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "faucet: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "backup":
			return runBackup(ctx, args[1:], getenv, stdout, stderr)
		case "reconcile":
			return runReconcile(ctx, args[1:], getenv, stdout, stderr)
		case "healthcheck":
			return runHealthcheck(ctx, args[1:], getenv, stdout, stderr)
		}
	}
	return runServer(ctx, args, getenv, stdout, stderr)
}

func runHealthcheck(ctx context.Context, args []string, getenv func(string) string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("healthcheck does not accept positional arguments: %v", fs.Args())
	}

	cfg, err := config.LoadForHealthcheck(getenv)
	if err != nil {
		return err
	}

	targetAddr := normalizeLoopbackTarget(cfg.ListenAddr)
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+targetAddr+"/healthz", nil)
	if err != nil {
		return fmt.Errorf("build healthcheck request: %w", err)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	_, _ = fmt.Fprintln(stdout, "ok")
	return nil
}

func normalizeLoopbackTarget(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::":
		return net.JoinHostPort("::1", port)
	default:
		return listenAddr
	}
}

func runServer(ctx context.Context, args []string, getenv func(string) string, _, stderr io.Writer) error {
	cfg, err := config.LoadWithValidator(getenv, args, func(s string) error {
		_, err := zcash.ValidateTestnetAddress(s)
		return err
	})
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	workerID := resolveWorkerID()

	switch cfg.AppMode {
	case config.ModeAll:
		return runModeAll(ctx, cfg, workerID, logger)
	case config.ModeAPI:
		return runModeAPI(ctx, cfg, logger)
	case config.ModeWorker:
		return runModeWorker(ctx, cfg, workerID, logger)
	default:
		return fmt.Errorf("unsupported APP_MODE %q", cfg.AppMode)
	}
}

func runModeAll(ctx context.Context, cfg config.Config, workerID string, logger *slog.Logger) error {
	if err := cfg.EnsureDBDir(); err != nil {
		return fmt.Errorf("ensure db directory: %w", err)
	}

	store, err := storage.OpenSQLite(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	w, err := buildWalletClient(cfg)
	if err != nil {
		return err
	}

	notifier := alerts.NewNotifier(cfg.AlertWebhookURL, alerts.WithLogger(logger))
	defer notifier.Close()

	hb := worker.NewHeartbeat(cfg, store, w, notifier, worker.WithHeartbeatLogger(logger))
	payoutWorker := worker.NewWorker(cfg, store, w, notifier, workerID, worker.WithLogger(logger))

	collector := metrics.NewCollector()
	handler := api.NewPublicHandler(api.ServerDependencies{
		Config:   cfg,
		Queue:    store,
		Wallet:   w,
		Metrics:  collector,
		WakeupFn: payoutWorker.Notify,
	})

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	srv := newHTTPServer(cfg.ListenAddr, handler)

	var metricsSrv *http.Server
	var metricsErrCh chan error
	if cfg.MetricsListenAddr != "" {
		mLn, mErr := net.Listen("tcp", cfg.MetricsListenAddr)
		if mErr != nil {
			_ = ln.Close()
			return fmt.Errorf("listen metrics %s: %w", cfg.MetricsListenAddr, mErr)
		}
		metricsSrv = newHTTPServer(cfg.MetricsListenAddr, collector.Handler(cfg, store, nil))
		metricsErrCh = make(chan error, 1)
		go func() {
			if err := metricsSrv.Serve(mLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				metricsErrCh <- err
			} else {
				metricsErrCh <- nil
			}
		}()
		logger.Info("metrics server started", "metricsListenAddr", mLn.Addr().String())
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	srvErrCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
		} else {
			srvErrCh <- nil
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = hb.Run(runCtx)
	}()
	go func() {
		defer wg.Done()
		_ = payoutWorker.Run(runCtx)
	}()

	logger.Info("taz-faucet started", "mode", cfg.AppMode, "listenAddr", ln.Addr().String(), "walletDriver", cfg.WalletDriver, "powEnabled", cfg.PoWEnabled)

	var serveErr error
	metricsDone := metricsSrv == nil
	select {
	case <-ctx.Done():
	case err := <-srvErrCh:
		if err != nil {
			serveErr = fmt.Errorf("http server error: %w", err)
		}
	case err := <-metricsErrCh:
		metricsDone = true
		if err != nil {
			serveErr = fmt.Errorf("metrics server error: %w", err)
		}
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	cancelShutdown()

	if serveErr == nil {
		if err := <-srvErrCh; err != nil {
			serveErr = fmt.Errorf("http server error: %w", err)
		}
	}
	if !metricsDone && metricsErrCh != nil {
		if err := <-metricsErrCh; err != nil && serveErr == nil {
			serveErr = fmt.Errorf("metrics server error: %w", err)
		}
	}

	cancelRun()
	wg.Wait()
	return serveErr
}

func runModeAPI(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	if err := cfg.EnsureDBDir(); err != nil {
		return fmt.Errorf("ensure db directory: %w", err)
	}

	store, err := storage.OpenSQLite(ctx, cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	collector := metrics.NewCollector()
	pubHandler := api.NewPublicHandler(api.ServerDependencies{
		Config:  cfg,
		Queue:   store,
		Wallet:  nil,
		Metrics: collector,
	})
	intHandler := api.NewInternalHandler(store, cfg.InternalAuthToken, nil)

	pubLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen public %s: %w", cfg.ListenAddr, err)
	}
	intLn, err := net.Listen("tcp", cfg.InternalListenAddr)
	if err != nil {
		_ = pubLn.Close()
		return fmt.Errorf("listen internal %s: %w", cfg.InternalListenAddr, err)
	}

	pubSrv := newHTTPServer(cfg.ListenAddr, pubHandler)
	intSrv := newHTTPServer(cfg.InternalListenAddr, intHandler)

	var metricsSrv *http.Server
	var metricsErrCh chan error
	if cfg.MetricsListenAddr != "" {
		mLn, mErr := net.Listen("tcp", cfg.MetricsListenAddr)
		if mErr != nil {
			_ = pubLn.Close()
			_ = intLn.Close()
			return fmt.Errorf("listen metrics %s: %w", cfg.MetricsListenAddr, mErr)
		}
		metricsSrv = newHTTPServer(cfg.MetricsListenAddr, collector.Handler(cfg, store, nil))
		metricsErrCh = make(chan error, 1)
		go func() {
			if err := metricsSrv.Serve(mLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				metricsErrCh <- err
			} else {
				metricsErrCh <- nil
			}
		}()
		logger.Info("metrics server started", "metricsListenAddr", mLn.Addr().String())
	}

	pubErrCh := make(chan error, 1)
	intErrCh := make(chan error, 1)
	go func() {
		if err := pubSrv.Serve(pubLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			pubErrCh <- err
		} else {
			pubErrCh <- nil
		}
	}()
	go func() {
		if err := intSrv.Serve(intLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			intErrCh <- err
		} else {
			intErrCh <- nil
		}
	}()

	logger.Info("taz-faucet started", "mode", cfg.AppMode, "listenAddr", pubLn.Addr().String(), "internalListenAddr", intLn.Addr().String(), "powEnabled", cfg.PoWEnabled)

	var serveErr error
	pubDone := false
	intDone := false
	metricsDone := metricsSrv == nil
	select {
	case <-ctx.Done():
	case err := <-pubErrCh:
		pubDone = true
		if err != nil {
			serveErr = fmt.Errorf("public http server error: %w", err)
		}
	case err := <-intErrCh:
		intDone = true
		if err != nil {
			serveErr = fmt.Errorf("internal http server error: %w", err)
		}
	case err := <-metricsErrCh:
		metricsDone = true
		if err != nil {
			serveErr = fmt.Errorf("metrics server error: %w", err)
		}
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	var shutWG sync.WaitGroup
	shutWG.Add(2)
	go func() {
		defer shutWG.Done()
		_ = pubSrv.Shutdown(shutdownCtx)
	}()
	go func() {
		defer shutWG.Done()
		_ = intSrv.Shutdown(shutdownCtx)
	}()
	if metricsSrv != nil {
		shutWG.Add(1)
		go func() {
			defer shutWG.Done()
			_ = metricsSrv.Shutdown(shutdownCtx)
		}()
	}
	shutWG.Wait()
	cancelShutdown()

	if !pubDone {
		if err := <-pubErrCh; err != nil && serveErr == nil {
			serveErr = fmt.Errorf("public http server error: %w", err)
		}
	}
	if !intDone {
		if err := <-intErrCh; err != nil && serveErr == nil {
			serveErr = fmt.Errorf("internal http server error: %w", err)
		}
	}
	if !metricsDone && metricsErrCh != nil {
		if err := <-metricsErrCh; err != nil && serveErr == nil {
			serveErr = fmt.Errorf("metrics server error: %w", err)
		}
	}
	return serveErr
}

func runModeWorker(ctx context.Context, cfg config.Config, workerID string, logger *slog.Logger) error {
	remoteQueue, err := storage.NewRemoteClaimQueue(cfg.InternalListenAddr, cfg.InternalAuthToken, nil)
	if err != nil {
		return fmt.Errorf("create remote claim queue: %w", err)
	}
	defer func() {
		_ = remoteQueue.Close()
	}()

	w, err := buildWalletClient(cfg)
	if err != nil {
		return err
	}

	notifier := alerts.NewNotifier(cfg.AlertWebhookURL, alerts.WithLogger(logger))
	defer notifier.Close()

	hb := worker.NewHeartbeat(cfg, remoteQueue, w, notifier, worker.WithHeartbeatLogger(logger))
	payoutWorker := worker.NewWorker(cfg, remoteQueue, w, notifier, workerID, worker.WithLogger(logger))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = hb.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		_ = payoutWorker.Run(ctx)
	}()

	logger.Info("taz-faucet started", "mode", cfg.AppMode, "internalAddr", cfg.InternalListenAddr, "walletDriver", cfg.WalletDriver, "workerId", workerID)

	<-ctx.Done()
	wg.Wait()
	return nil
}

func buildWalletClient(cfg config.Config) (wallet.WalletClient, error) {
	switch cfg.WalletDriver {
	case config.WalletDriverMock:
		return wallet.NewMockWallet(cfg), nil
	case config.WalletDriverRPC:
		client, err := wallet.NewRPCClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("create rpc wallet client: %w", err)
		}
		return client, nil
	case config.WalletDriverZingo:
		client, err := wallet.NewZingoClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("create zingo wallet client: %w", err)
		}
		return client, nil
	default:
		return nil, fmt.Errorf("unsupported WALLET_DRIVER %q", cfg.WalletDriver)
	}
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func resolveWorkerID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return fmt.Sprintf("worker-%d", os.Getpid())
	}
	return fmt.Sprintf("%s-%d", host, os.Getpid())
}
