package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the HTTP timeout applied to each webhook POST.
	DefaultTimeout = 5 * time.Second
	// DefaultLowBalanceCooldown is the minimum interval between repeated low-balance alerts while low.
	DefaultLowBalanceCooldown = 1 * time.Hour
	defaultQueueSize          = 32
)

// Event identifies the alert category.
type Event string

const (
	EventManualReview Event = "manual_review"
	EventLowBalance   Event = "low_balance"
)

// Payload is the JSON body sent to ALERT_WEBHOOK_URL.
type Payload struct {
	Event        Event  `json:"event"`
	Timestamp    int64  `json:"timestamp"`
	ClaimID      string `json:"claimId"`
	Detail       string `json:"detail"`
	SpendableZat int64  `json:"spendableZat"`
	ThresholdZat int64  `json:"thresholdZat"`
}

// Option configures a Notifier.
type Option func(*Notifier)

// WithHTTPClient overrides the default 5s timeout HTTP client.
func WithHTTPClient(c *http.Client) Option {
	return func(n *Notifier) {
		if c != nil {
			n.client = c
		}
	}
}

// WithClock overrides the time source used for timestamps and rate-limiting.
func WithClock(fn func() time.Time) Option {
	return func(n *Notifier) {
		if fn != nil {
			n.now = fn
		}
	}
}

// WithCooldown overrides the low-balance alert repeat cooldown (default 1 hour).
func WithCooldown(d time.Duration) Option {
	return func(n *Notifier) {
		if d > 0 {
			n.cooldown = d
		}
	}
}

// WithLogger overrides the structured logger used for safe delivery warnings.
func WithLogger(l *slog.Logger) Option {
	return func(n *Notifier) {
		if l != nil {
			n.logger = l
		}
	}
}

// Notifier asynchronously dispatches alert webhooks without blocking callers.
type Notifier struct {
	webhookURL string
	client     *http.Client
	now        func() time.Time
	cooldown   time.Duration
	logger     *slog.Logger

	mu             sync.Mutex
	lastLowAlertAt time.Time
	closed         bool
	queue          chan Payload
	wg             sync.WaitGroup
}

// NewNotifier creates a non-blocking webhook notifier. If webhookURL is empty,
// alert calls are safe no-ops.
func NewNotifier(webhookURL string, opts ...Option) *Notifier {
	n := &Notifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: DefaultTimeout},
		now:        func() time.Time { return time.Now().UTC() },
		cooldown:   DefaultLowBalanceCooldown,
		logger:     slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(n)
		}
	}
	if n.webhookURL != "" {
		n.queue = make(chan Payload, defaultQueueSize)
		n.wg.Add(1)
		go n.run()
	}
	return n
}

// NotifyManualReview enqueues a manual_review alert for a claim.
func (n *Notifier) NotifyManualReview(_ context.Context, claimID, detail string) {
	if n == nil || n.webhookURL == "" {
		return
	}
	now := n.now().UTC()
	n.enqueue(Payload{
		Event:     EventManualReview,
		Timestamp: now.Unix(),
		ClaimID:   claimID,
		Detail:    detail,
	})
}

// CheckBalance evaluates hot wallet spendable balance against thresholdZat.
// If spendableZat < thresholdZat (with thresholdZat > 0), a low_balance alert is
// emitted at most once per cooldown (default 1 hour) while low. When
// spendableZat recovers (>= thresholdZat) or thresholdZat <= 0, the cooldown
// state resets immediately.
func (n *Notifier) CheckBalance(_ context.Context, spendableZat, thresholdZat int64) {
	if n == nil {
		return
	}
	n.mu.Lock()
	if thresholdZat <= 0 || spendableZat >= thresholdZat {
		n.lastLowAlertAt = time.Time{}
		n.mu.Unlock()
		return
	}
	now := n.now().UTC()
	if !n.lastLowAlertAt.IsZero() && now.Sub(n.lastLowAlertAt) < n.cooldown {
		n.mu.Unlock()
		return
	}
	n.lastLowAlertAt = now
	closed := n.closed
	n.mu.Unlock()

	if closed || n.webhookURL == "" {
		return
	}

	n.enqueue(Payload{
		Event:        EventLowBalance,
		Timestamp:    now.Unix(),
		Detail:       fmt.Sprintf("hot wallet spendable balance %d zat is below threshold %d zat", spendableZat, thresholdZat),
		SpendableZat: spendableZat,
		ThresholdZat: thresholdZat,
	})
}

// NotifyLowBalance is an alias for CheckBalance.
func (n *Notifier) NotifyLowBalance(ctx context.Context, spendableZat, thresholdZat int64) {
	n.CheckBalance(ctx, spendableZat, thresholdZat)
}

// NotifyBalanceRecovered explicitly resets the low-balance alert cooldown.
func (n *Notifier) NotifyBalanceRecovered() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.lastLowAlertAt = time.Time{}
	n.mu.Unlock()
}

// Close stops accepting new alerts and waits for queued deliveries to finish.
func (n *Notifier) Close() {
	if n == nil {
		return
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	if n.queue != nil {
		close(n.queue)
	}
	n.mu.Unlock()

	n.wg.Wait()
}

func (n *Notifier) enqueue(p Payload) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.queue == nil {
		return
	}
	select {
	case n.queue <- p:
	default:
		n.logger.Warn("alert webhook queue full; dropping alert", "event", string(p.Event))
	}
}

func (n *Notifier) run() {
	defer n.wg.Done()
	for p := range n.queue {
		n.deliver(p)
	}
}

func (n *Notifier) deliver(p Payload) {
	body, err := json.Marshal(p)
	if err != nil {
		n.logger.Warn("alert webhook marshal failed", "event", string(p.Event), "err", err)
		return
	}

	timeout := DefaultTimeout
	if n.client != nil && n.client.Timeout > 0 {
		timeout = n.client.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
	if err != nil {
		// Never log raw webhookURL, which may contain secret tokens.
		n.logger.Warn("alert webhook request build failed", "event", string(p.Event))
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			n.logger.Warn("alert webhook delivery failed", "event", string(p.Event), "err", urlErr.Err)
		} else {
			n.logger.Warn("alert webhook delivery failed", "event", string(p.Event), "err", err)
		}
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		n.logger.Warn("alert webhook returned non-2xx status", "event", string(p.Event), "status", resp.StatusCode)
	}
}
