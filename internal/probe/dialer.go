package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/ErenYeager1836/provenstrike/internal/scope"
)

// Resolver resolves a hostname to addresses. Overridable for tests.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// DefaultResolver uses the system resolver.
func DefaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ScopedDialer returns a DialContext function that resolves the host, checks
// every candidate address against the policy at dial time, and connects only to
// an address the policy allows — so the IP that was approved is the IP that is
// connected to. It is the single chokepoint both the HTTP client and the
// recording proxy dial through, so neither can be rebound out of scope.
func ScopedDialer(p *scope.Policy, resolver Resolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if resolver == nil {
		resolver = DefaultResolver
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip}
		} else {
			addrs, err = resolver(ctx, host)
			if err != nil {
				return nil, err
			}
		}
		var lastErr error = fmt.Errorf("%w: %s resolved to no addresses", scope.ErrOutOfScope, host)
		for _, ip := range addrs {
			if err := p.CheckResolved(host, ip); err != nil {
				lastErr = err
				continue
			}
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
