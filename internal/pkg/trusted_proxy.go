package pkg

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type TrustedProxies struct{ trusted []netip.Prefix }

func NewTrustedProxies(trustedProxies []string) (*TrustedProxies, error) {
	h := &TrustedProxies{}
	for _, value := range trustedProxies {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			ip, ipErr := netip.ParseAddr(value)
			if ipErr != nil {
				return nil, fmt.Errorf("invalid trusted proxy entry %q", value)
			}
			ip = ip.Unmap()
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		h.trusted = append(h.trusted, prefix.Masked())
	}
	return h, nil
}

func (h *TrustedProxies) TrustsRequest(r *http.Request) bool {
	if h == nil {
		return false
	}
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	ip, err := netip.ParseAddr(remote)
	return err == nil && h.isTrusted(ip.Unmap())
}

func (h *TrustedProxies) isTrusted(ip netip.Addr) bool {
	if h == nil {
		return false
	}
	for _, prefix := range h.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (h *TrustedProxies) ClientIP(r *http.Request) netip.Addr {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	peer, err := netip.ParseAddr(remote)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !h.isTrusted(peer) {
		return peer
	}
	if len(r.Header.Values("X-Forwarded-For")) > 1 || len(r.Header.Values("X-Real-IP")) > 1 {
		return peer
	}
	// Walk from the closest proxy to the first untrusted hop. Never trust the
	// leftmost value blindly; the original client may have supplied it.
	if value := r.Header.Get("X-Forwarded-For"); value != "" {
		parts := strings.Split(value, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				return peer
			}
			ip = ip.Unmap()
			if i == 0 || !h.isTrusted(ip) {
				return ip
			}
		}
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		return ip.Unmap()
	}
	return peer
}
