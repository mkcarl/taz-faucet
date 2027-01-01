package security

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// DefaultMaxJSONBodyBytes is the maximum allowed JSON request body size (4 KiB).
	DefaultMaxJSONBodyBytes int64 = 4096

	// PoWAlgorithmArgon2id matches config.PoWAlgorithmArgon2id.
	PoWAlgorithmArgon2id = "argon2id-v1"
)

type errorEnvelope struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	RetryAfterSeconds int64  `json:"retryAfterSeconds,omitempty"`
}

// WriteError writes the canonical SPEC.md §8.1 JSON error envelope.
func WriteError(w http.ResponseWriter, status int, code, message string, retryAfter int64) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusTooManyRequests && retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorEnvelope{
		Error: errorDetail{
			Code:              code,
			Message:           message,
			RetryAfterSeconds: retryAfter,
		},
	})
}

// BuildCSP constructs the strict Content-Security-Policy header value per SPEC.md §8.2.
func BuildCSP(powAlgorithm string, turnstileEnabled bool) string {
	scriptSrc := []string{"'self'"}
	if powAlgorithm == PoWAlgorithmArgon2id {
		scriptSrc = append(scriptSrc, "'wasm-unsafe-eval'")
	}
	frameSrc := "'none'"
	if turnstileEnabled {
		scriptSrc = append(scriptSrc, "https://challenges.cloudflare.com")
		frameSrc = "https://challenges.cloudflare.com"
	}

	directives := []string{
		"default-src 'self'",
		"script-src " + strings.Join(scriptSrc, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"connect-src 'self'",
		"frame-src " + frameSrc,
		"worker-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	}
	return strings.Join(directives, "; ")
}

// SecurityHeaders applies strict security headers and CSP to every HTTP response,
// including static SPA assets and Web Worker scripts.
func SecurityHeaders(powAlgorithm string, turnstileEnabled bool) func(http.Handler) http.Handler {
	csp := BuildCSP(powAlgorithm, turnstileEnabled)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
			h.Set("Content-Security-Policy", csp)
			next.ServeHTTP(w, r)
		})
	}
}

// NoStore disables caching on API and health/readiness endpoints.
func NoStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

// TrustedProxyMiddleware validates r.RemoteAddr against trustedCIDRs, extracts the client IP
// from headerName, derives ClientIdentity using hmacKey and optional hmacPrevKey, and
// attaches it to the request context.
func TrustedProxyMiddleware(headerName string, trustedCIDRs []netip.Prefix, hmacKey, hmacPrevKey []byte) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, err := ExtractClientIP(r, headerName, trustedCIDRs)
			if err != nil {
				if errors.Is(err, ErrProxyUntrusted) {
					WriteError(w, http.StatusForbidden, "proxy_untrusted", "Request did not arrive from a trusted proxy.", 0)
					return
				}
				WriteError(w, http.StatusBadRequest, "invalid_client_ip", "Missing or invalid client IP header.", 0)
				return
			}

			identity := DeriveClientIdentity(ip, hmacKey, hmacPrevKey)
			ctx := WithClientIdentity(r.Context(), identity)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RateLimitByIP enforces a token bucket rate limit keyed by ClientIdentity.PrimaryIPKey.
func RateLimitByIP(limiter *Limiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if limiter != nil {
				if id, ok := ClientIdentityFromContext(r.Context()); ok && id.PrimaryIPKey != "" {
					if allowed, retryAfter := limiter.Allow(id.PrimaryIPKey); !allowed {
						WriteError(w, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded; please retry later.", retryAfter)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireJSONBody enforces Content-Type: application/json (415 unsupported_media_type)
// and wraps r.Body with http.MaxBytesReader capped at maxBytes.
func RequireJSONBody(maxBytes int64) func(http.Handler) http.Handler {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxJSONBodyBytes
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.", 0)
				return
			}
			if r.ContentLength > maxBytes {
				WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Request body exceeds maximum allowed size.", 0)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// DecodeJSONBody decodes a strict JSON request body (disallowing unknown fields and trailing data)
// and writes the appropriate 413 payload_too_large or 400 invalid_request error envelope on failure.
func DecodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		writeJSONDecodeError(w, err)
		return err
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing JSON data")
		}
		writeJSONDecodeError(w, err)
		return err
	}

	return nil
}

// IsPayloadTooLarge reports whether err represents an http.MaxBytesError.
func IsPayloadTooLarge(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func writeJSONDecodeError(w http.ResponseWriter, err error) {
	if IsPayloadTooLarge(err) {
		WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Request body exceeds maximum allowed size.", 0)
		return
	}
	WriteError(w, http.StatusBadRequest, "invalid_request", "Malformed JSON request body.", 0)
}
