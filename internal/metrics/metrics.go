package metrics

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/storage"
)

const (
	visitorWindowSeconds int64 = 86400
	maxVisitorEntries          = 50000
	pruneIntervalSeconds int64 = 60
)

var claimStatuses = []string{
	storage.ClaimStatusQueued,
	storage.ClaimStatusSending,
	storage.ClaimStatusSent,
	storage.ClaimStatusFailed,
	storage.ClaimStatusManualReview,
}

var sessionStatuses = []string{
	storage.SessionStatusActive,
	storage.SessionStatusClaimed,
	storage.SessionStatusExpired,
	storage.SessionStatusClosed,
}

type reqKey struct {
	endpoint string
	method   string
	status   int
}

// Collector tracks privacy-preserving in-memory HTTP request counters and
// rolling 24h unique HMAC IP keys (never raw IPs).
type Collector struct {
	mu           sync.Mutex
	requests     map[reqKey]uint64
	visitors     map[string]int64
	lastPrunedAt int64
}

// NewCollector constructs an empty Collector.
func NewCollector() *Collector {
	return &Collector{
		requests: make(map[reqKey]uint64),
		visitors: make(map[string]int64),
	}
}

// NormalizeEndpoint collapses dynamic path segments (claim/session IDs) into
// low-cardinality labels so Prometheus cardinality stays bounded.
func NormalizeEndpoint(rawPath string) string {
	switch {
	case rawPath == "/healthz":
		return "/healthz"
	case rawPath == "/readyz":
		return "/readyz"
	case rawPath == "/api/stats":
		return "/api/stats"
	case rawPath == "/api/claim":
		return "/api/claim"
	case strings.HasPrefix(rawPath, "/api/claim/"):
		return "/api/claim/:id"
	case rawPath == "/api/session/start":
		return "/api/session/start"
	case strings.HasPrefix(rawPath, "/api/session/") && strings.HasSuffix(rawPath, "/share"):
		return "/api/session/:id/share"
	case strings.HasPrefix(rawPath, "/api/session/"):
		return "/api/session/:id"
	case rawPath == "/api" || strings.HasPrefix(rawPath, "/api/"):
		return "/other"
	case rawPath == "/internal" || strings.HasPrefix(rawPath, "/internal/"):
		return "/other"
	default:
		return "/spa"
	}
}

func normalizeMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		return "OTHER"
	}
}

// RecordRequest increments the request counter for the normalized endpoint, method, and status.
func (c *Collector) RecordRequest(rawPath, method string, status int) {
	if c == nil {
		return
	}
	if status <= 0 {
		status = http.StatusOK
	}
	k := reqKey{
		endpoint: NormalizeEndpoint(rawPath),
		method:   normalizeMethod(method),
		status:   status,
	}
	c.mu.Lock()
	c.requests[k]++
	c.mu.Unlock()
}

// RecordVisitor records a privacy-preserving HMAC-SHA256 IP key with timestamp now.
// Raw client IPs must never be passed to this method.
func (c *Collector) RecordVisitor(ipKey string, now int64) {
	if c == nil || ipKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if now-c.lastPrunedAt >= pruneIntervalSeconds || len(c.visitors) >= maxVisitorEntries {
		c.pruneVisitorsLocked(now)
	}
	if _, exists := c.visitors[ipKey]; exists || len(c.visitors) < maxVisitorEntries {
		c.visitors[ipKey] = now
	}
}

func (c *Collector) pruneVisitorsLocked(now int64) {
	cutoff := now - visitorWindowSeconds
	for k, ts := range c.visitors {
		if ts < cutoff {
			delete(c.visitors, k)
		}
	}
	c.lastPrunedAt = now
}

func (c *Collector) snapshot(now int64) (uniqueVisitors int, reqs []struct {
	key   reqKey
	count uint64
}) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneVisitorsLocked(now)
	uniqueVisitors = len(c.visitors)

	reqs = make([]struct {
		key   reqKey
		count uint64
	}, 0, len(c.requests))
	for k, v := range c.requests {
		reqs = append(reqs, struct {
			key   reqKey
			count uint64
		}{key: k, count: v})
	}
	slices.SortFunc(reqs, func(a, b struct {
		key   reqKey
		count uint64
	}) int {
		if d := strings.Compare(a.key.endpoint, b.key.endpoint); d != 0 {
			return d
		}
		if d := strings.Compare(a.key.method, b.key.method); d != 0 {
			return d
		}
		return a.key.status - b.key.status
	})
	return uniqueVisitors, reqs
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// Middleware wraps an http.Handler to record normalized request counts by status code.
func (c *Collector) Middleware(next http.Handler) http.Handler {
	if c == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		c.RecordRequest(r.URL.Path, r.Method, rec.status)
	})
}

// Handler returns an HTTP handler serving Prometheus text exposition on /metrics.
func (c *Collector) Handler(cfg config.Config, reader storage.MetricsReader, clock func() int64) http.Handler {
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	maxHeartbeatAge := max(int64(60), 3*cfg.WorkerPollIntervalSeconds)

	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		now := clock()
		snap, err := reader.GetMetricsSnapshot(r.Context(), now, cfg.DailyCapZat)
		if err != nil {
			http.Error(w, "failed to collect metrics", http.StatusInternalServerError)
			return
		}

		uniqueVisitors, reqs := c.snapshot(now)

		heartbeatAge := int64(0)
		if snap.Node.UpdatedAt > 0 && now > snap.Node.UpdatedAt {
			heartbeatAge = now - snap.Node.UpdatedAt
		}
		tipAge := int64(0)
		if snap.Node.TipTime > 0 && now > snap.Node.TipTime {
			tipAge = now - snap.Node.TipTime
		}
		nodeSynced := 0
		if snap.Node.Synced && snap.Node.UpdatedAt > 0 && (now-snap.Node.UpdatedAt) <= maxHeartbeatAge {
			nodeSynced = 1
		}

		var b strings.Builder
		b.Grow(4096)

		writeMetricHeader(&b, "taz_faucet_node_synced", "gauge", "1 if node and wallet are synced with a fresh heartbeat, else 0.")
		fmt.Fprintf(&b, "taz_faucet_node_synced %d\n", nodeSynced)

		writeMetricHeader(&b, "taz_faucet_chain_tip_height", "gauge", "Latest chain tip block height reported by the node.")
		fmt.Fprintf(&b, "taz_faucet_chain_tip_height %d\n", snap.Node.ChainTipHeight)

		writeMetricHeader(&b, "taz_faucet_wallet_synced_height", "gauge", "Latest synced block height reported by the wallet.")
		fmt.Fprintf(&b, "taz_faucet_wallet_synced_height %d\n", snap.Node.WalletSyncedHeight)

		writeMetricHeader(&b, "taz_faucet_tip_age_seconds", "gauge", "Age in seconds of the latest chain tip block.")
		fmt.Fprintf(&b, "taz_faucet_tip_age_seconds %d\n", tipAge)

		writeMetricHeader(&b, "taz_faucet_heartbeat_age_seconds", "gauge", "Age in seconds of the latest worker heartbeat.")
		fmt.Fprintf(&b, "taz_faucet_heartbeat_age_seconds %d\n", heartbeatAge)

		writeMetricHeader(&b, "taz_faucet_wallet_spendable_taz", "gauge", "Hot wallet spendable balance in TAZ.")
		fmt.Fprintf(&b, "taz_faucet_wallet_spendable_taz %s\n", formatTAZFloat(snap.Node.SpendableZat))

		writeMetricHeader(&b, "taz_faucet_wallet_unconfirmed_taz", "gauge", "Hot wallet unconfirmed balance in TAZ.")
		fmt.Fprintf(&b, "taz_faucet_wallet_unconfirmed_taz %s\n", formatTAZFloat(snap.Node.UnconfirmedZat))

		writeMetricHeader(&b, "taz_faucet_wallet_ready_notes", "gauge", "Count of spendable wallet notes ready for payouts.")
		fmt.Fprintf(&b, "taz_faucet_wallet_ready_notes %d\n", snap.Node.ReadyNoteCount)

		writeMetricHeader(&b, "taz_faucet_dispensed_24h_taz", "gauge", "TAZ dispensed or reserved in the rolling 24h window.")
		fmt.Fprintf(&b, "taz_faucet_dispensed_24h_taz %s\n", formatTAZFloat(snap.Dispensed24hZat))

		writeMetricHeader(&b, "taz_faucet_dispensed_total_taz", "counter", "Cumulative all-time TAZ sent.")
		fmt.Fprintf(&b, "taz_faucet_dispensed_total_taz %s\n", formatTAZFloat(snap.DispensedTotalZat))

		writeMetricHeader(&b, "taz_faucet_daily_cap_taz", "gauge", "Configured rolling 24h global payout cap in TAZ.")
		fmt.Fprintf(&b, "taz_faucet_daily_cap_taz %s\n", formatTAZFloat(snap.DailyCapZat))

		writeMetricHeader(&b, "taz_faucet_remaining_cap_taz", "gauge", "Remaining rolling 24h global payout cap in TAZ.")
		fmt.Fprintf(&b, "taz_faucet_remaining_cap_taz %s\n", formatTAZFloat(snap.RemainingCapZat))

		writeMetricHeader(&b, "taz_faucet_claims_total", "gauge", "Total claims in SQLite grouped by status.")
		for _, st := range claimStatuses {
			fmt.Fprintf(&b, "taz_faucet_claims_total{status=%q} %d\n", st, snap.ClaimsTotal[st])
		}

		writeMetricHeader(&b, "taz_faucet_claims_24h", "gauge", "Claims created in the rolling 24h window grouped by status.")
		for _, st := range claimStatuses {
			fmt.Fprintf(&b, "taz_faucet_claims_24h{status=%q} %d\n", st, snap.Claims24h[st])
		}

		writeMetricHeader(&b, "taz_faucet_unique_visitors_24h", "gauge", "Distinct HMAC-hashed visitor IP keys seen on /api/* in the rolling 24h window.")
		fmt.Fprintf(&b, "taz_faucet_unique_visitors_24h %d\n", uniqueVisitors)

		writeMetricHeader(&b, "taz_faucet_unique_claimers_24h", "gauge", "Distinct HMAC-hashed claimer IP keys in claims over the rolling 24h window.")
		fmt.Fprintf(&b, "taz_faucet_unique_claimers_24h %d\n", snap.UniqueClaimers24h)

		writeMetricHeader(&b, "taz_faucet_unique_miners_24h", "gauge", "Distinct HMAC-hashed miner IP keys starting PoW sessions over the rolling 24h window.")
		fmt.Fprintf(&b, "taz_faucet_unique_miners_24h %d\n", snap.UniqueMiners24h)

		writeMetricHeader(&b, "taz_faucet_pow_active_sessions", "gauge", "Currently active non-expired PoW sessions.")
		fmt.Fprintf(&b, "taz_faucet_pow_active_sessions %d\n", snap.ActiveSessions)

		writeMetricHeader(&b, "taz_faucet_pow_sessions_total", "gauge", "Total PoW sessions in SQLite grouped by status.")
		for _, st := range sessionStatuses {
			fmt.Fprintf(&b, "taz_faucet_pow_sessions_total{status=%q} %d\n", st, snap.SessionsTotal[st])
		}

		writeMetricHeader(&b, "taz_faucet_pow_shares_accepted_total", "counter", "Cumulative all-time accepted PoW shares.")
		fmt.Fprintf(&b, "taz_faucet_pow_shares_accepted_total %d\n", snap.SharesTotal)

		writeMetricHeader(&b, "taz_faucet_pow_shares_24h", "gauge", "Accepted PoW shares in the rolling 24h window.")
		fmt.Fprintf(&b, "taz_faucet_pow_shares_24h %d\n", snap.Shares24h)

		writeMetricHeader(&b, "taz_faucet_http_requests_total", "counter", "HTTP requests served by normalized endpoint, method, and status code.")
		for _, entry := range reqs {
			fmt.Fprintf(
				&b,
				"taz_faucet_http_requests_total{endpoint=%q,method=%q,status=%q} %d\n",
				entry.key.endpoint,
				entry.key.method,
				strconv.Itoa(entry.key.status),
				entry.count,
			)
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(b.String()))
		}
	})
	return mux
}

func writeMetricHeader(b *strings.Builder, name, typ, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func formatTAZFloat(zat int64) string {
	return config.FormatZatAsTAZ(zat)
}
