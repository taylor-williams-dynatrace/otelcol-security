package ioc

import (
	"fmt"
	"net/netip"
	"strings"
)

// Store is an immutable, read-only snapshot of all indicators. It is built
// off the hot path by a Builder and swapped in atomically, so lookups need no
// locking.
type Store struct {
	hashes  map[string]*Indicator
	ips     map[netip.Addr]*Indicator
	ipPorts map[netip.AddrPort]*Indicator
	domains map[string]*Indicator
	urls    map[string]*Indicator
}

// Empty returns a store with no indicators.
func Empty() *Store { return NewBuilder(nil).Build() }

// Len returns the total number of indexed indicators.
func (s *Store) Len() int {
	return len(s.hashes) + len(s.ips) + len(s.ipPorts) + len(s.domains) + len(s.urls)
}

// Counts returns indicator counts per index, for logging and metrics.
func (s *Store) Counts() map[string]int {
	return map[string]int{
		"hash":    len(s.hashes),
		"ip":      len(s.ips),
		"ip:port": len(s.ipPorts),
		"domain":  len(s.domains),
		"url":     len(s.urls),
	}
}

// LookupHash matches an MD5, SHA1 or SHA256 hex digest.
func (s *Store) LookupHash(v string) *Indicator {
	if len(s.hashes) == 0 {
		return nil
	}
	v = strings.TrimSpace(v)
	if isLowerHex(v) { // common case: no allocation
		return s.hashes[v]
	}
	n, _, ok := NormalizeHash(v)
	if !ok {
		return nil
	}
	return s.hashes[n]
}

// LookupAddr matches a bare IP. IP:port indicators are also indexed by their
// IP, so a C2 listed as 1.2.3.4:443 matches a connection log that only
// records 1.2.3.4.
func (s *Store) LookupAddr(a netip.Addr) *Indicator {
	if len(s.ips) == 0 {
		return nil
	}
	return s.ips[a.Unmap().WithZone("")]
}

// LookupAddrPort prefers an exact ip:port match and falls back to the IP.
func (s *Store) LookupAddrPort(ap netip.AddrPort) *Indicator {
	ap = netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	if ind := s.ipPorts[ap]; ind != nil {
		return ind
	}
	return s.LookupAddr(ap.Addr())
}

// LookupDomain matches a hostname. With matchSubdomains, a.b.evil.com also
// matches an indicator for evil.com (stopping before the TLD).
func (s *Store) LookupDomain(d string, matchSubdomains bool) *Indicator {
	if len(s.domains) == 0 {
		return nil
	}
	n, ok := NormalizeDomain(d)
	if !ok {
		return nil
	}
	if ind := s.domains[n]; ind != nil || !matchSubdomains {
		return ind
	}
	for {
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return nil
		}
		n = n[i+1:]
		if !strings.Contains(n, ".") { // reached the TLD
			return nil
		}
		if ind := s.domains[n]; ind != nil {
			return ind
		}
	}
}

// LookupURL matches a full URL after normalization.
func (s *Store) LookupURL(u string) *Indicator {
	if len(s.urls) == 0 {
		return nil
	}
	n, ok := NormalizeURL(u)
	if !ok {
		return nil
	}
	return s.urls[n]
}

// Builder accumulates indicators from all providers into a new Store.
type Builder struct {
	s       *Store
	allow   *Allowlist
	Skipped int // invalid, non-public or allowlisted indicators
}

// NewBuilder creates a builder. allow may be nil.
func NewBuilder(allow *Allowlist) *Builder {
	return &Builder{
		allow: allow,
		s: &Store{
			hashes:  map[string]*Indicator{},
			ips:     map[netip.Addr]*Indicator{},
			ipPorts: map[netip.AddrPort]*Indicator{},
			domains: map[string]*Indicator{},
			urls:    map[string]*Indicator{},
		},
	}
}

// better reports whether candidate should replace existing.
func better(candidate, existing *Indicator) bool {
	if existing == nil {
		return true
	}
	if candidate.Confidence != existing.Confidence {
		return candidate.Confidence > existing.Confidence
	}
	return candidate.FirstSeen.After(existing.FirstSeen)
}

// Add normalizes and indexes one indicator. It returns false if the
// indicator was invalid, non-public, or allowlisted.
func (b *Builder) Add(in Indicator) bool {
	ind := in // copy; the store owns its own value
	switch {
	case in.Type.IsHash():
		v, t, ok := NormalizeHash(in.Value)
		if !ok || (b.allow != nil && b.allow.AllowsHash(v)) {
			b.Skipped++
			return false
		}
		ind.Value, ind.Type = v, t
		if better(&ind, b.s.hashes[v]) {
			b.s.hashes[v] = &ind
		}
	case in.Type == TypeIP:
		a, ok := ParseIP(in.Value)
		if !ok || !IsPublicIP(a) || (b.allow != nil && b.allow.AllowsIP(a)) {
			b.Skipped++
			return false
		}
		ind.Value = a.String()
		if better(&ind, b.s.ips[a]) {
			b.s.ips[a] = &ind
		}
	case in.Type == TypeIPPort:
		ap, ok := ParseIPPort(in.Value)
		if !ok || !IsPublicIP(ap.Addr()) || (b.allow != nil && b.allow.AllowsIP(ap.Addr())) {
			b.Skipped++
			return false
		}
		ind.Value = ap.String()
		p := &ind
		if better(p, b.s.ipPorts[ap]) {
			b.s.ipPorts[ap] = p
		}
		if better(p, b.s.ips[ap.Addr()]) {
			b.s.ips[ap.Addr()] = p
		}
	case in.Type == TypeDomain:
		d, ok := NormalizeDomain(in.Value)
		if !ok || (b.allow != nil && b.allow.AllowsDomain(d)) {
			b.Skipped++
			return false
		}
		ind.Value = d
		if better(&ind, b.s.domains[d]) {
			b.s.domains[d] = &ind
		}
	case in.Type == TypeURL:
		u, ok := NormalizeURL(in.Value)
		if !ok {
			b.Skipped++
			return false
		}
		if host, ok := URLHost(u); ok && b.allow != nil {
			if a, err := netip.ParseAddr(host); err == nil {
				if b.allow.AllowsIP(a) {
					b.Skipped++
					return false
				}
			} else if b.allow.AllowsDomain(host) {
				b.Skipped++
				return false
			}
		}
		ind.Value = u
		if better(&ind, b.s.urls[u]) {
			b.s.urls[u] = &ind
		}
	default:
		b.Skipped++
		return false
	}
	return true
}

// Build returns the finished store. The builder must not be used afterwards.
func (b *Builder) Build() *Store {
	s := b.s
	b.s = nil
	return s
}

// Allowlist suppresses indicators that would match your own or known-good
// infrastructure (corporate CIDRs, CDNs, package mirrors, signed in-house
// binaries).
type Allowlist struct {
	prefixes []netip.Prefix
	domains  map[string]struct{}
	hashes   map[string]struct{}
}

// NewAllowlist parses CIDRs or bare IPs, domains (which also cover their
// subdomains) and hashes.
func NewAllowlist(cidrs, domains, hashes []string) (*Allowlist, error) {
	a := &Allowlist{domains: map[string]struct{}{}, hashes: map[string]struct{}{}}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if p, err := netip.ParsePrefix(c); err == nil {
			a.prefixes = append(a.prefixes, p.Masked())
			continue
		}
		ip, ok := ParseIP(c)
		if !ok {
			return nil, fmt.Errorf("allowlist: invalid CIDR or IP %q", c)
		}
		a.prefixes = append(a.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
	}
	for _, d := range domains {
		n, ok := NormalizeDomain(d)
		if !ok {
			return nil, fmt.Errorf("allowlist: invalid domain %q", d)
		}
		a.domains[n] = struct{}{}
	}
	for _, h := range hashes {
		n, _, ok := NormalizeHash(h)
		if !ok {
			return nil, fmt.Errorf("allowlist: invalid hash %q", h)
		}
		a.hashes[n] = struct{}{}
	}
	return a, nil
}

func (a *Allowlist) AllowsIP(ip netip.Addr) bool {
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether d or any parent domain is allowlisted.
func (a *Allowlist) AllowsDomain(d string) bool {
	if len(a.domains) == 0 {
		return false
	}
	for {
		if _, ok := a.domains[d]; ok {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
	}
}

func (a *Allowlist) AllowsHash(h string) bool {
	_, ok := a.hashes[h]
	return ok
}
