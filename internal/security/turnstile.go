package security

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTurnstileVerifyURL is Cloudflare's Turnstile siteverify endpoint.
	DefaultTurnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	defaultTurnstileTimeout   = 5 * time.Second
	maxTurnstileResponseBytes = 1 << 20 // 1 MiB
)

var (
	// ErrTurnstileRequired indicates a missing or empty Turnstile response token.
	ErrTurnstileRequired = errors.New("turnstile token required")
	// ErrTurnstileFailed indicates Turnstile verification failed or could not be completed.
	ErrTurnstileFailed = errors.New("turnstile verification failed")
)

// TurnstileVerifier verifies Cloudflare Turnstile client tokens.
type TurnstileVerifier interface {
	Verify(ctx context.Context, token string) error
}

// NoopVerifier always succeeds. It MUST only be constructed when TURNSTILE_DISABLED=true.
type NoopVerifier struct{}

// Verify implements TurnstileVerifier.
func (NoopVerifier) Verify(context.Context, string) error {
	return nil
}

// HTTPVerifier verifies Turnstile tokens against Cloudflare's siteverify endpoint.
// It fails closed on empty secret, HTTP/network errors, timeouts, or non-true success.
type HTTPVerifier struct {
	secretKey  string
	verifyURL  string
	httpClient *http.Client
	timeout    time.Duration
}

type siteverifyResponse struct {
	Success bool `json:"success"`
}

// NewTurnstileVerifier constructs a TurnstileVerifier.
// NoopVerifier is returned ONLY when disabled is true.
func NewTurnstileVerifier(disabled bool, secretKey string) TurnstileVerifier {
	if disabled {
		return NoopVerifier{}
	}
	return NewHTTPVerifier(secretKey, DefaultTurnstileVerifyURL, nil)
}

// NewHTTPVerifier constructs an HTTPVerifier targeting verifyURL (defaults to DefaultTurnstileVerifyURL).
func NewHTTPVerifier(secretKey, verifyURL string, httpClient *http.Client) *HTTPVerifier {
	if verifyURL == "" {
		verifyURL = DefaultTurnstileVerifyURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTurnstileTimeout}
	}
	return &HTTPVerifier{
		secretKey:  secretKey,
		verifyURL:  verifyURL,
		httpClient: httpClient,
		timeout:    defaultTurnstileTimeout,
	}
}

// Verify posts secret and response (intentionally omitting remoteip) to Turnstile siteverify.
func (v *HTTPVerifier) Verify(ctx context.Context, token string) error {
	if strings.TrimSpace(token) == "" {
		return ErrTurnstileRequired
	}
	if v == nil || v.secretKey == "" || v.verifyURL == "" {
		return ErrTurnstileFailed
	}

	timeout := v.timeout
	if timeout <= 0 {
		timeout = defaultTurnstileTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Intentionally omit "remoteip" so client IPs are never transmitted off-box.
	form := url.Values{
		"secret":   {v.secretKey},
		"response": {token},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return ErrTurnstileFailed
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := v.httpClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	resp, err := client.Do(req)
	if err != nil {
		return ErrTurnstileFailed
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ErrTurnstileFailed
	}

	var decoded siteverifyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTurnstileResponseBytes)).Decode(&decoded); err != nil {
		return ErrTurnstileFailed
	}
	if !decoded.Success {
		return ErrTurnstileFailed
	}
	return nil
}
