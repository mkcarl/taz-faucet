package api

import (
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/taz-faucet/taz-faucet/internal/config"
	"github.com/taz-faucet/taz-faucet/internal/metrics"
	"github.com/taz-faucet/taz-faucet/internal/security"
	"github.com/taz-faucet/taz-faucet/internal/storage"
	"github.com/taz-faucet/taz-faucet/internal/wallet"
	"github.com/taz-faucet/taz-faucet/web"
)

// ServerDependencies configures the public HTTP handler.
type ServerDependencies struct {
	Config    config.Config
	Queue     storage.ClaimQueue
	Wallet    wallet.WalletClient // Non-nil in --mode=all, nil in --mode=api.
	Turnstile security.TurnstileVerifier
	Metrics   *metrics.Collector // Optional Prometheus metrics collector.
	WakeupFn  func()             // Wakes payout worker in --mode=all.
	Clock     func() int64       // Defaults to time.Now().Unix().
}

type server struct {
	cfg                 config.Config
	queue               storage.ClaimQueue
	wallet              wallet.WalletClient
	turnstile           security.TurnstileVerifier
	metrics             *metrics.Collector
	wakeupFn            func()
	clock               func() int64
	ipGetLimiter        *security.Limiter
	ipPostLimiter       *security.Limiter
	sessionShareLimiter *security.Limiter
	distFS              fs.FS
}

// NewPublicHandler constructs the public HTTP handler serving /healthz, /readyz,
// /api/*, and the embedded Vite SPA with strict security headers on every response.
func NewPublicHandler(deps ServerDependencies) http.Handler {
	clock := deps.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	turnstile := deps.Turnstile
	if turnstile == nil {
		turnstile = security.NewTurnstileVerifier(deps.Config.TurnstileDisabled, deps.Config.TurnstileSecretKey)
	}
	distFS, err := fs.Sub(web.DistFS, "dist")
	if err != nil {
		distFS = web.DistFS
	}

	s := &server{
		cfg:                 deps.Config,
		queue:               deps.Queue,
		wallet:              deps.Wallet,
		turnstile:           turnstile,
		metrics:             deps.Metrics,
		wakeupFn:            deps.WakeupFn,
		clock:               clock,
		ipGetLimiter:        security.NewLimiter(5, 30, 10*time.Minute),
		ipPostLimiter:       security.NewLimiter(0.5, 10, 10*time.Minute),
		sessionShareLimiter: security.NewLimiter(3, 15, 10*time.Minute),
		distFS:              distFS,
	}

	proxyMW := security.TrustedProxyMiddleware(
		s.cfg.TrustedProxyHeader,
		s.cfg.TrustedProxyCIDRs,
		s.cfg.IPHMACKey,
		s.cfg.IPHMACPrevKey,
	)

	apiMux := proxyMW(http.HandlerFunc(s.routeAPI))
	apiHandler := security.NoStore(apiMux)
	healthHandler := security.NoStore(http.HandlerFunc(s.routeHealth))

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/healthz" || p == "/readyz":
			healthHandler.ServeHTTP(w, r)
		case p == "/api" || strings.HasPrefix(p, "/api/"):
			apiHandler.ServeHTTP(w, r)
		case p == "/internal" || strings.HasPrefix(p, "/internal/"):
			security.NoStore(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
			})).ServeHTTP(w, r)
		default:
			s.serveSPA(w, r)
		}
	})

	handler := security.SecurityHeaders(s.cfg.PoWAlgorithm, !s.cfg.TurnstileDisabled)(root)
	if s.metrics != nil {
		return s.metrics.Middleware(handler)
	}
	return handler
}

func (s *server) wakeup() {
	if s.wakeupFn != nil {
		s.wakeupFn()
	}
}

func (s *server) routeHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
		return
	}
	switch r.URL.Path {
	case "/healthz":
		s.handleHealthz(w, r)
	case "/readyz":
		s.handleReadyz(w, r)
	default:
		security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
	}
}

func (s *server) routeAPI(w http.ResponseWriter, r *http.Request) {
	if s.metrics != nil {
		if id, ok := security.ClientIdentityFromContext(r.Context()); ok && id.PrimaryIPKey != "" {
			s.metrics.RecordVisitor(id.PrimaryIPKey, s.clock())
		}
	}
	p := r.URL.Path

	switch {
	case p == "/api/stats":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
			return
		}
		security.RateLimitByIP(s.ipGetLimiter)(http.HandlerFunc(s.handleStats)).ServeHTTP(w, r)

	case p == "/api/claim":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
			return
		}
		security.RateLimitByIP(s.ipPostLimiter)(
			security.RequireJSONBody(security.DefaultMaxJSONBodyBytes)(
				http.HandlerFunc(s.handleClaim),
			),
		).ServeHTTP(w, r)

	case strings.HasPrefix(p, "/api/claim/"):
		claimID := strings.TrimPrefix(p, "/api/claim/")
		if claimID == "" || strings.Contains(claimID, "/") {
			security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
			return
		}
		security.RateLimitByIP(s.ipGetLimiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleGetClaim(w, r, claimID)
		})).ServeHTTP(w, r)

	case p == "/api/session" || strings.HasPrefix(p, "/api/session/"):
		s.routeSessionAPI(w, r)

	default:
		security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
	}
}

func (s *server) routeSessionAPI(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.PoWEnabled {
		// Enforce IP rate limit before returning 404 so /api/session/* cannot bypass rate limits.
		limiter := s.ipGetLimiter
		if r.Method == http.MethodPost {
			limiter = s.ipPostLimiter
		}
		security.RateLimitByIP(limiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			security.WriteError(w, http.StatusNotFound, "not_found", "Proof-of-work sessions are disabled.", 0)
		})).ServeHTTP(w, r)
		return
	}

	p := r.URL.Path
	if p == "/api/session/start" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
			return
		}
		security.RateLimitByIP(s.ipPostLimiter)(
			security.RequireJSONBody(security.DefaultMaxJSONBodyBytes)(
				http.HandlerFunc(s.handleStartSession),
			),
		).ServeHTTP(w, r)
		return
	}

	rest := strings.TrimPrefix(p, "/api/session/")
	if rest == "" || p == "/api/session" {
		security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
		return
	}

	if strings.HasSuffix(rest, "/share") {
		sessionID := strings.TrimSuffix(rest, "/share")
		if sessionID == "" || strings.Contains(sessionID, "/") {
			security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
			return
		}
		security.RateLimitByIP(s.ipPostLimiter)(
			s.rateLimitSession(sessionID)(
				security.RequireJSONBody(security.DefaultMaxJSONBodyBytes)(
					http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						s.handleSubmitShare(w, r, sessionID)
					}),
				),
			),
		).ServeHTTP(w, r)
		return
	}

	if strings.Contains(rest, "/") {
		security.WriteError(w, http.StatusNotFound, "not_found", "Requested resource was not found.", 0)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		security.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", 0)
		return
	}
	security.RateLimitByIP(s.ipGetLimiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleGetSession(w, r, rest)
	})).ServeHTTP(w, r)
}

func (s *server) rateLimitSession(sessionID string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.sessionShareLimiter != nil && sessionID != "" {
				if allowed, retryAfter := s.sessionShareLimiter.Allow(sessionID); !allowed {
					security.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Session share rate limit exceeded; please retry later.", retryAfter)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *server) serveSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cleaned := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" {
		rel = "index.html"
	}

	if s.serveFSFile(w, r, rel) {
		return
	}

	// Never fall back to index.html for missing static assets or /assets/* routes.
	if isAssetRequest(cleaned) {
		http.NotFound(w, r)
		return
	}

	if !s.serveFSFile(w, r, "index.html") {
		http.NotFound(w, r)
	}
}

func (s *server) serveFSFile(w http.ResponseWriter, r *http.Request, name string) bool {
	if s.distFS == nil {
		return false
	}
	f, err := s.distFS.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return false
	}

	rs, ok := f.(io.ReadSeeker)
	if !ok {
		return false
	}

	if ct := contentTypeForExt(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), rs)
	return true
}

func contentTypeForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".wasm":
		return "application/wasm"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".xml":
		return "application/xml; charset=utf-8"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		return mime.TypeByExtension(ext)
	}
}

func isAssetRequest(cleanedPath string) bool {
	if strings.HasPrefix(cleanedPath, "/assets/") || cleanedPath == "/assets" {
		return true
	}
	ext := strings.ToLower(path.Ext(cleanedPath))
	switch ext {
	case ".js", ".mjs", ".css", ".wasm", ".map", ".json", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".txt", ".xml", ".woff", ".woff2":
		return true
	default:
		return false
	}
}
