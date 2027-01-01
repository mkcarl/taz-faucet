package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func testHMACKeys() ([]byte, []byte) {
	curr := []byte("0123456789abcdef0123456789abcdef")
	prev := []byte("fedcba9876543210fedcba9876543210")
	return curr, prev
}

func defaultTrustedCIDRs() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
	}
}

func decodeErrorBody(t *testing.T, body *bytes.Buffer) errorEnvelope {
	t.Helper()
	var env errorEnvelope
	if err := json.Unmarshal(body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope %q: %v", body.String(), err)
	}
	return env
}

func TestIPNormalizationAndKeys(t *testing.T) {
	curr, prev := testHMACKeys()

	v4 := netip.MustParseAddr("1.2.3.4")
	mapped := netip.MustParseAddr("::ffff:1.2.3.4")

	k4 := ComputeIPKey(curr, v4)
	kMapped := ComputeIPKey(curr, mapped)
	if len(k4) != 64 {
		t.Fatalf("expected 64-char hex HMAC, got %d (%q)", len(k4), k4)
	}
	if k4 != kMapped {
		t.Fatalf("expected IPv4-mapped IPv6 key to equal IPv4 key: %q != %q", kMapped, k4)
	}
	if p := ComputeIPv6PrefixKey(curr, v4); p != "" {
		t.Fatalf("expected empty IPv6 prefix key for IPv4, got %q", p)
	}
	if p := ComputeIPv6PrefixKey(curr, mapped); p != "" {
		t.Fatalf("expected empty IPv6 prefix key for IPv4-mapped IPv6, got %q", p)
	}

	v6a := netip.MustParseAddr("2001:db8:1234:aaaa::1")
	v6b := netip.MustParseAddr("2001:db8:1234:bbbb::99")
	v6other := netip.MustParseAddr("2001:db8:5678:aaaa::1")

	pa := ComputeIPv6PrefixKey(curr, v6a)
	pb := ComputeIPv6PrefixKey(curr, v6b)
	pc := ComputeIPv6PrefixKey(curr, v6other)
	if len(pa) != 64 {
		t.Fatalf("expected 64-char prefix key, got %d", len(pa))
	}
	if pa != pb {
		t.Fatalf("expected same /48 prefix key: %q != %q", pa, pb)
	}
	if pa == pc {
		t.Fatalf("expected different /48 prefix key for distinct /48")
	}

	id := DeriveClientIdentity(v6a, curr, prev)
	if id.PrimaryIPKey != ComputeIPKey(curr, v6a) {
		t.Fatalf("unexpected PrimaryIPKey: %q", id.PrimaryIPKey)
	}
	if len(id.IPKeys) != 2 {
		t.Fatalf("expected 2 IPKeys with rotation key, got %d", len(id.IPKeys))
	}
	if id.IPKeys[1] != ComputeIPKey(prev, v6a) {
		t.Fatalf("expected previous HMAC IP key in IPKeys[1]")
	}
	if len(id.PrefixKeys) != 2 {
		t.Fatalf("expected 2 PrefixKeys with rotation key, got %d", len(id.PrefixKeys))
	}
	if id.PrefixKeys[1] != ComputeIPv6PrefixKey(prev, v6a) {
		t.Fatalf("expected previous HMAC prefix key in PrefixKeys[1]")
	}

	idNoPrev := DeriveClientIdentity(mapped, curr, nil)
	if len(idNoPrev.IPKeys) != 1 || idNoPrev.IPKeys[0] != k4 {
		t.Fatalf("unexpected IPKeys without prev key: %+v", idNoPrev.IPKeys)
	}
	if len(idNoPrev.PrefixKeys) != 0 {
		t.Fatalf("expected no PrefixKeys for IPv4-mapped address, got %+v", idNoPrev.PrefixKeys)
	}
}

func TestTrustedProxyAndClientIPExtraction(t *testing.T) {
	curr, prev := testHMACKeys()
	cidrs := defaultTrustedCIDRs()

	mw := TrustedProxyMiddleware("cf-connecting-ip", cidrs, curr, prev)

	t.Run("trusted ipv4 loopback", func(t *testing.T) {
		var got ClientIdentity
		var ok bool
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, ok = ClientIdentityFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
		req.RemoteAddr = "127.0.0.1:43210"
		req.Header.Set("CF-Connecting-IP", "::ffff:203.0.113.5")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if !ok {
			t.Fatal("expected ClientIdentity in context")
		}
		want := ComputeIPKey(curr, netip.MustParseAddr("203.0.113.5"))
		if got.PrimaryIPKey != want {
			t.Fatalf("expected normalized PrimaryIPKey %q, got %q", want, got.PrimaryIPKey)
		}
	})

	t.Run("trusted ipv6 loopback", func(t *testing.T) {
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
		req.RemoteAddr = "[::1]:54321"
		req.Header.Set("CF-Connecting-IP", "2001:db8:abcd::1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("untrusted remote addr returns 403 proxy_untrusted", func(t *testing.T) {
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("handler should not be reached")
		}))

		for _, remote := range []string{"192.0.2.10:1234", "10.0.0.5:8080", "invalid-remote"} {
			req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
			req.RemoteAddr = remote
			req.Header.Set("CF-Connecting-IP", "203.0.113.5")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("remote=%q expected 403, got %d", remote, rec.Code)
			}
			env := decodeErrorBody(t, rec.Body)
			if env.Error.Code != "proxy_untrusted" {
				t.Fatalf("remote=%q expected proxy_untrusted, got %q", remote, env.Error.Code)
			}
		}
	})

	t.Run("missing empty repeated or invalid header returns 400 invalid_client_ip", func(t *testing.T) {
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("handler should not be reached")
		}))

		cases := []struct {
			name   string
			values []string
		}{
			{name: "missing", values: nil},
			{name: "empty", values: []string{""}},
			{name: "whitespace", values: []string{"   "}},
			{name: "repeated", values: []string{"203.0.113.5", "203.0.113.6"}},
			{name: "unparseable", values: []string{"not-an-ip"}},
			{name: "csv", values: []string{"203.0.113.5, 203.0.113.6"}},
			{name: "zoned", values: []string{"fe80::1%eth0"}},
		}

		for _, tc := range cases {
			req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
			req.RemoteAddr = "127.0.0.1:9999"
			for _, v := range tc.values {
				req.Header.Add("CF-Connecting-IP", v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: expected 400, got %d (%s)", tc.name, rec.Code, rec.Body.String())
			}
			env := decodeErrorBody(t, rec.Body)
			if env.Error.Code != "invalid_client_ip" {
				t.Fatalf("%s: expected invalid_client_ip, got %q", tc.name, env.Error.Code)
			}
		}
	})
}

func TestSecurityHeadersAndCSP(t *testing.T) {
	t.Run("sha256-v1 without turnstile", func(t *testing.T) {
		h := SecurityHeaders("sha256-v1", false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q", got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("X-Frame-Options = %q", got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("Referrer-Policy = %q", got)
		}
		if got := rec.Header().Get("Permissions-Policy"); got != "geolocation=(), microphone=(), camera=()" {
			t.Fatalf("Permissions-Policy = %q", got)
		}

		csp := rec.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "blob:") {
			t.Fatalf("CSP must not contain blob:, got %q", csp)
		}
		if !strings.Contains(csp, "worker-src 'self'") {
			t.Fatalf("CSP missing worker-src 'self': %q", csp)
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("CSP missing frame-ancestors 'none': %q", csp)
		}
		if strings.Contains(csp, "'wasm-unsafe-eval'") {
			t.Fatalf("CSP must not include wasm-unsafe-eval for sha256-v1: %q", csp)
		}
		if strings.Contains(csp, "https://challenges.cloudflare.com") {
			t.Fatalf("CSP must not include cloudflare turnstile origin when disabled: %q", csp)
		}
		if !strings.Contains(csp, "frame-src 'none'") {
			t.Fatalf("CSP must set frame-src 'none' when turnstile disabled: %q", csp)
		}
	})

	t.Run("argon2id-v1 with turnstile", func(t *testing.T) {
		h := SecurityHeaders("argon2id-v1", true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/worker.js", nil))

		csp := rec.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "blob:") {
			t.Fatalf("CSP must not contain blob:, got %q", csp)
		}
		if !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com") {
			t.Fatalf("unexpected script-src in CSP: %q", csp)
		}
		if !strings.Contains(csp, "frame-src https://challenges.cloudflare.com") {
			t.Fatalf("unexpected frame-src in CSP: %q", csp)
		}
	})

	t.Run("NoStore sets cache headers", func(t *testing.T) {
		h := NoStore(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stats", nil))

		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q", got)
		}
		if got := rec.Header().Get("Pragma"); got != "no-cache" {
			t.Fatalf("Pragma = %q", got)
		}
	})
}

func TestTurnstileFailClosed(t *testing.T) {
	if _, ok := NewTurnstileVerifier(true, "").(NoopVerifier); !ok {
		t.Fatal("expected NoopVerifier when disabled=true")
	}
	if _, ok := NewTurnstileVerifier(false, "secret").(*HTTPVerifier); !ok {
		t.Fatal("expected *HTTPVerifier when disabled=false")
	}
	if err := (NoopVerifier{}).Verify(context.Background(), ""); err != nil {
		t.Fatalf("expected NoopVerifier to allow empty token, got %v", err)
	}

	t.Run("missing token returns ErrTurnstileRequired", func(t *testing.T) {
		v := NewHTTPVerifier("secret", "http://127.0.0.1:1/unused", nil)
		if err := v.Verify(context.Background(), "   "); !errors.Is(err, ErrTurnstileRequired) {
			t.Fatalf("expected ErrTurnstileRequired, got %v", err)
		}
	})

	t.Run("success omits remoteip and passes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatal(err)
			}
			if vals.Get("secret") != "test-secret" || vals.Get("response") != "tok-123" {
				t.Fatalf("unexpected form values: %v", vals)
			}
			if vals.Has("remoteip") {
				t.Fatalf("remoteip must NOT be sent to Turnstile: %v", vals)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true}`))
		}))
		defer srv.Close()

		v := NewHTTPVerifier("test-secret", srv.URL, srv.Client())
		if err := v.Verify(context.Background(), "tok-123"); err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
	})

	t.Run("success=false returns ErrTurnstileFailed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":false}`))
		}))
		defer srv.Close()

		v := NewHTTPVerifier("test-secret", srv.URL, srv.Client())
		if err := v.Verify(context.Background(), "bad-tok"); !errors.Is(err, ErrTurnstileFailed) {
			t.Fatalf("expected ErrTurnstileFailed, got %v", err)
		}
	})

	t.Run("http 500 returns ErrTurnstileFailed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		v := NewHTTPVerifier("test-secret", srv.URL, srv.Client())
		if err := v.Verify(context.Background(), "tok"); !errors.Is(err, ErrTurnstileFailed) {
			t.Fatalf("expected ErrTurnstileFailed, got %v", err)
		}
	})

	t.Run("invalid json returns ErrTurnstileFailed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{not-json`))
		}))
		defer srv.Close()

		v := NewHTTPVerifier("test-secret", srv.URL, srv.Client())
		if err := v.Verify(context.Background(), "tok"); !errors.Is(err, ErrTurnstileFailed) {
			t.Fatalf("expected ErrTurnstileFailed, got %v", err)
		}
	})

	t.Run("timeout returns ErrTurnstileFailed", func(t *testing.T) {
		stop := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(stop)
			srv.Close()
		}()

		v := NewHTTPVerifier("test-secret", srv.URL, srv.Client())
		v.timeout = 40 * time.Millisecond
		if err := v.Verify(context.Background(), "tok"); !errors.Is(err, ErrTurnstileFailed) {
			t.Fatalf("expected ErrTurnstileFailed on timeout, got %v", err)
		}
	})

	t.Run("empty secret fails closed", func(t *testing.T) {
		v := NewHTTPVerifier("", "http://127.0.0.1:1/unused", nil)
		if err := v.Verify(context.Background(), "tok"); !errors.Is(err, ErrTurnstileFailed) {
			t.Fatalf("expected ErrTurnstileFailed, got %v", err)
		}
	})
}

func TestRequireJSONBody(t *testing.T) {
	mw := RequireJSONBody(DefaultMaxJSONBodyBytes)

	type sampleReq struct {
		Address string `json:"address"`
	}

	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sampleReq
		if err := DecodeJSONBody(w, r, &req); err != nil {
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("non-json content-type returns 415", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/claim", strings.NewReader(`{"address":"tm1"}`))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415, got %d", rec.Code)
		}
		env := decodeErrorBody(t, rec.Body)
		if env.Error.Code != "unsupported_media_type" {
			t.Fatalf("expected unsupported_media_type, got %q", env.Error.Code)
		}
	})

	t.Run("application/json with charset succeeds", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/claim", strings.NewReader(`{"address":"tm1"}`))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("payload larger than 4096 bytes returns 413 (known and unknown content length)", func(t *testing.T) {
		oversized := `{"address":"` + strings.Repeat("a", 5000) + `"}`

		// Known Content-Length
		req1 := httptest.NewRequest(http.MethodPost, "/api/claim", strings.NewReader(oversized))
		req1.Header.Set("Content-Type", "application/json")
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("known length: expected 413, got %d", rec1.Code)
		}
		if env := decodeErrorBody(t, rec1.Body); env.Error.Code != "payload_too_large" {
			t.Fatalf("known length: expected payload_too_large, got %q", env.Error.Code)
		}

		// Unknown Content-Length (streaming / MaxBytesReader path)
		req2 := httptest.NewRequest(http.MethodPost, "/api/claim", io.NopCloser(strings.NewReader(oversized)))
		req2.ContentLength = -1
		req2.Header.Set("Content-Type", "application/json")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("unknown length: expected 413, got %d", rec2.Code)
		}
		if env := decodeErrorBody(t, rec2.Body); env.Error.Code != "payload_too_large" {
			t.Fatalf("unknown length: expected payload_too_large, got %q", env.Error.Code)
		}
	})

	t.Run("unknown field returns 400 invalid_request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/claim", strings.NewReader(`{"address":"tm1","extra":1}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorBody(t, rec.Body); env.Error.Code != "invalid_request" {
			t.Fatalf("expected invalid_request, got %q", env.Error.Code)
		}
	})
}

func TestRateLimiterTokenBucketAndEviction(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	lim := newLimiterWithClock(0.5, 2, 30*time.Second, 100, func() time.Time { return now })

	// Burst of 2 succeeds.
	if ok, retry := lim.Allow("k1"); !ok || retry != 0 {
		t.Fatalf("1st request failed: ok=%v retry=%d", ok, retry)
	}
	if ok, retry := lim.Allow("k1"); !ok || retry != 0 {
		t.Fatalf("2nd request failed: ok=%v retry=%d", ok, retry)
	}

	// 3rd request exhausted: at 0.5 req/s, 1 token takes 2s.
	ok, retry := lim.Allow("k1")
	if ok {
		t.Fatal("expected 3rd request to be rate-limited")
	}
	if retry != 2 {
		t.Fatalf("expected retryAfter=2s, got %d", retry)
	}

	// Advance 2 seconds -> refills 1 token.
	now = now.Add(2 * time.Second)
	if ok, retry := lim.Allow("k1"); !ok || retry != 0 {
		t.Fatalf("expected request after 2s refill to succeed: ok=%v retry=%d", ok, retry)
	}

	// Add second key and verify lazy eviction after idleTTL.
	if ok, _ := lim.Allow("k2"); !ok {
		t.Fatal("expected k2 to be allowed")
	}
	if lim.Len() != 2 {
		t.Fatalf("expected 2 buckets, got %d", lim.Len())
	}

	now = now.Add(31 * time.Second)
	// Trigger lazy eviction via Allow on a new key.
	if ok, _ := lim.Allow("k3"); !ok {
		t.Fatal("expected k3 to be allowed")
	}
	if lim.Len() != 1 {
		t.Fatalf("expected k1 and k2 to be lazily evicted leaving only k3, got %d", lim.Len())
	}
}

func TestRateLimiterConcurrencyAndMiddleware(t *testing.T) {
	lim := NewLimiter(10, 5, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				lim.Allow("shared-key")
			}
		}(g)
	}
	wg.Wait()

	// Middleware integration test returning 429 rate_limited.
	mw := RateLimitByIP(NewLimiter(0.5, 1, time.Minute))
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	ctx := WithClientIdentity(context.Background(), ClientIdentity{PrimaryIPKey: "iphash1"})
	req1 := httptest.NewRequest(http.MethodPost, "/api/claim", nil).WithContext(ctx)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first request, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/claim", nil).WithContext(ctx)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second request, got %d", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	env := decodeErrorBody(t, rec2.Body)
	if env.Error.Code != "rate_limited" || env.Error.RetryAfterSeconds < 1 {
		t.Fatalf("unexpected error envelope: %+v", env)
	}
}

func TestWriteErrorEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, http.StatusBadRequest, "invalid_address", "bad addr", 0)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "retryAfterSeconds") {
		t.Fatalf("expected retryAfterSeconds omitted when 0, got %s", rec.Body.String())
	}
}
