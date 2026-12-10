package ioc

import (
	"net/netip"
	"net/url"
	"strings"
)

// NormalizeHash lowercases and validates a hex digest. It returns the hash
// type inferred from its length (32=MD5, 40=SHA1, 64=SHA256).
func NormalizeHash(s string) (string, Type, bool) {
	s = strings.TrimSpace(s)
	var t Type
	switch len(s) {
	case 32:
		t = TypeMD5
	case 40:
		t = TypeSHA1
	case 64:
		t = TypeSHA256
	default:
		return "", TypeUnknown, false
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
			b[i] = c
		case c >= 'A' && c <= 'F':
			b[i] = c + ('a' - 'A')
		default:
			return "", TypeUnknown, false
		}
	}
	return string(b), t, true
}

func isLowerHex(s string) bool {
	switch len(s) {
	case 32, 40, 64:
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParseIP parses a bare IP address, unmapping IPv4-in-IPv6 and dropping zones.
func ParseIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// ParseIPPort parses "1.2.3.4:443" or "[::1]:443".
func ParseIPPort(s string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), true
}

// IsPublicIP reports whether an address is routable on the public internet.
// Indicators for private, loopback, link-local, multicast or unspecified
// addresses are discarded to avoid false positives.
func IsPublicIP(a netip.Addr) bool {
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublicV4 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Special-purpose IPv4 ranges not covered by netip's predicates.
var nonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved, incl. broadcast
}

// NormalizeDomain lowercases a hostname and strips a trailing dot. It rejects
// values that are IP addresses or contain characters that cannot appear in a
// hostname.
func NormalizeDomain(s string) (string, bool) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c >= 0x80) {
			return "", false
		}
	}
	return s, true
}

// NormalizeURL canonicalizes a URL so feed values and observed values compare
// equal: lowercase scheme and host, default ports removed, empty path -> "/",
// fragment dropped. Path and query are kept as-is.
func NormalizeURL(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") { // IPv6 literal
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	u.Host = host
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path == "" && u.RawPath == "" {
		u.Path = "/"
	}
	return u.String(), true
}

// URLHost returns the lowercase hostname of a URL (without port).
func URLHost(s string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return "", false
	}
	return strings.ToLower(u.Hostname()), true
}

// Detect classifies a raw string. Used by the plain-text file provider and
// by the optional body scanner.
func Detect(s string) (Type, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return TypeUnknown, false
	}
	if _, t, ok := NormalizeHash(s); ok {
		return t, true
	}
	if _, ok := ParseIPPort(s); ok {
		return TypeIPPort, true
	}
	if _, ok := ParseIP(s); ok {
		return TypeIP, true
	}
	if _, ok := NormalizeURL(s); ok {
		return TypeURL, true
	}
	if _, ok := NormalizeDomain(s); ok {
		return TypeDomain, true
	}
	return TypeUnknown, false
}
