package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
)

var (
	// ErrProxyUntrusted indicates the immediate peer address is not in TRUSTED_PROXY_CIDRS.
	ErrProxyUntrusted = errors.New("proxy untrusted")
	// ErrInvalidClientIP indicates the trusted proxy client IP header is missing, repeated, or unparseable.
	ErrInvalidClientIP = errors.New("invalid client ip")
)

// ClientIdentity holds privacy-preserving HMAC-SHA256 digests derived from the client's IP.
// Raw client IP addresses are never stored on ClientIdentity or logged.
type ClientIdentity struct {
	PrimaryIPKey string
	IPKeys       []string
	PrefixKeys   []string
}

type clientIdentityContextKey struct{}

// WithClientIdentity attaches a ClientIdentity to ctx.
func WithClientIdentity(ctx context.Context, id ClientIdentity) context.Context {
	return context.WithValue(ctx, clientIdentityContextKey{}, id)
}

// ClientIdentityFromContext retrieves the ClientIdentity stored by TrustedProxyMiddleware.
func ClientIdentityFromContext(ctx context.Context) (ClientIdentity, bool) {
	id, ok := ctx.Value(clientIdentityContextKey{}).(ClientIdentity)
	return id, ok
}

// ComputeIPKey normalizes ip via Unmap() and returns lowercase hex HMAC-SHA256(hmacKey, ip.AsSlice()).
func ComputeIPKey(hmacKey []byte, ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	return hmacSHA256Hex(hmacKey, ip.AsSlice())
}

// ComputeIPv6PrefixKey normalizes ip via Unmap() and, if IPv6, returns lowercase hex
// HMAC-SHA256(hmacKey, masked /48 prefix bytes). For IPv4 (or invalid) addresses it returns "".
func ComputeIPv6PrefixKey(hmacKey []byte, ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is6() {
		return ""
	}
	prefixAddr := netip.PrefixFrom(ip, 48).Masked().Addr()
	return hmacSHA256Hex(hmacKey, prefixAddr.AsSlice())
}

// DeriveClientIdentity computes current and optional previous-key HMAC digests for ip.
func DeriveClientIdentity(ip netip.Addr, hmacKey, hmacPrevKey []byte) ClientIdentity {
	ip = ip.Unmap()
	primary := ComputeIPKey(hmacKey, ip)
	ipKeys := make([]string, 0, 2)
	if primary != "" {
		ipKeys = append(ipKeys, primary)
	}
	if len(hmacPrevKey) > 0 {
		if prev := ComputeIPKey(hmacPrevKey, ip); prev != "" && prev != primary {
			ipKeys = append(ipKeys, prev)
		}
	}

	var prefixKeys []string
	if ip.Is6() {
		prefixKeys = make([]string, 0, 2)
		p := ComputeIPv6PrefixKey(hmacKey, ip)
		if p != "" {
			prefixKeys = append(prefixKeys, p)
		}
		if len(hmacPrevKey) > 0 {
			if prevP := ComputeIPv6PrefixKey(hmacPrevKey, ip); prevP != "" && prevP != p {
				prefixKeys = append(prefixKeys, prevP)
			}
		}
	}

	return ClientIdentity{
		PrimaryIPKey: primary,
		IPKeys:       ipKeys,
		PrefixKeys:   prefixKeys,
	}
}

// ExtractClientIP verifies that r.RemoteAddr belongs to trustedCIDRs and extracts a single,
// valid client IP from headerName, returning addr.Unmap().
func ExtractClientIP(r *http.Request, headerName string, trustedCIDRs []netip.Prefix) (netip.Addr, error) {
	if r == nil {
		return netip.Addr{}, ErrProxyUntrusted
	}

	remoteIP, ok := parseRemoteIP(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, ErrProxyUntrusted
	}
	remoteIP = remoteIP.Unmap()
	if !ipInPrefixes(remoteIP, trustedCIDRs) {
		return netip.Addr{}, ErrProxyUntrusted
	}

	canonicalHeader := http.CanonicalHeaderKey(headerName)
	if canonicalHeader == "" {
		return netip.Addr{}, ErrInvalidClientIP
	}

	vals := r.Header.Values(canonicalHeader)
	if len(vals) != 1 || vals[0] == "" {
		return netip.Addr{}, ErrInvalidClientIP
	}

	clientIP, err := netip.ParseAddr(vals[0])
	if err != nil || !clientIP.IsValid() || clientIP.Zone() != "" {
		return netip.Addr{}, ErrInvalidClientIP
	}

	return clientIP.Unmap(), nil
}

func parseRemoteIP(remoteAddr string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr(), ap.Addr().IsValid()
	}
	if addr, err := netip.ParseAddr(remoteAddr); err == nil {
		return addr, addr.IsValid()
	}
	return netip.Addr{}, false
}

func ipInPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func hmacSHA256Hex(key, msg []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}
