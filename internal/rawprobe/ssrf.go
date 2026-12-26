package rawprobe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// DialFunc matches the signature expected by net/http.Transport.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// BlockedAddressError is returned when a dial would reach an address forbidden
// by the rawprobe SSRF policy. It is a typed error so probes can distinguish
// policy rejection from ordinary transport failures.
type BlockedAddressError struct {
	Host string
	Addr netip.Addr
}

func (e *BlockedAddressError) Error() string {
	if e == nil {
		return "rawprobe: blocked address"
	}
	if e.Host != "" {
		return fmt.Sprintf("rawprobe: blocked address %s resolved from %q", e.Addr, e.Host)
	}
	return fmt.Sprintf("rawprobe: blocked address %s", e.Addr)
}

var blockedCIDRs = mustParsePrefixes(
	"0.0.0.0/8",       // "this network" / unspecified range
	"100.64.0.0/10",   // CGNAT
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1 documentation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2 documentation
	"203.0.113.0/24",  // TEST-NET-3 documentation
	"240.0.0.0/4",     // reserved / broadcast
	"100::/64",        // IPv6 discard-only prefix
	"2001:db8::/32",   // IPv6 documentation
	"fc00::/7",        // IPv6 unique local addresses
	"64:ff9b::/96",    // NAT64 well-known prefix
	"64:ff9b:1::/48",  // NAT64 local-use prefix
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsBlockedAddr reports whether ip is forbidden for rawprobe network access.
// IPv4-mapped IPv6 addresses are unmapped before classification, and any
// interface-scoped (zoned) address is rejected.
func IsBlockedAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedCIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// lookupNetIP is a package variable so offline tests can deterministically
// exercise DNS resolution paths without external network access.
var lookupNetIP = net.DefaultResolver.LookupNetIP

// NewHardenedDialer returns a dial function that validates resolved IPs at
// dial time, unmaps IPv4-mapped IPv6 addresses, fails closed if any resolved
// address is blocked (unless allowPrivate is true), and dials the validated
// literal IP so DNS cannot rebind between validation and connect.
//
// Secondary/server-supplied URLs must always use allowPrivate == false.
func NewHardenedDialer(allowPrivate bool, dialer *net.Dialer) DialFunc {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("rawprobe: split dial address %q: %w", addr, err)
		}
		if host == "" {
			return nil, fmt.Errorf("rawprobe: empty dial host in %q", addr)
		}

		var selected netip.Addr
		if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
			selected = literal.Unmap()
			if !allowPrivate && IsBlockedAddr(selected) {
				return nil, &BlockedAddressError{Host: host, Addr: selected}
			}
		} else {
			ips, lookupErr := lookupNetIP(ctx, "ip", host)
			if lookupErr != nil {
				return nil, fmt.Errorf("rawprobe: resolve %q: %w", host, lookupErr)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("rawprobe: resolve %q: no addresses", host)
			}
			resolved := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				ip = ip.Unmap()
				if !allowPrivate && IsBlockedAddr(ip) {
					return nil, &BlockedAddressError{Host: host, Addr: ip}
				}
				resolved = append(resolved, ip)
			}
			selected = resolved[0]
		}

		literalAddr := net.JoinHostPort(selected.String(), port)
		conn, err := dialer.DialContext(ctx, network, literalAddr)
		if err != nil {
			return nil, fmt.Errorf("rawprobe: dial %s: %w", literalAddr, err)
		}
		return conn, nil
	}
}
