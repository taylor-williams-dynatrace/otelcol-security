// Package ioc holds the indicator-of-compromise model, normalization helpers
// and the immutable lookup store used on the processor hot path.
package ioc

import (
	"net/netip"
	"time"
)

// Type is the kind of observable an indicator describes.
type Type uint8

const (
	TypeUnknown Type = iota
	TypeMD5
	TypeSHA1
	TypeSHA256
	TypeIP
	TypeIPPort
	TypeDomain
	TypeURL
)

func (t Type) String() string {
	switch t {
	case TypeMD5:
		return "md5"
	case TypeSHA1:
		return "sha1"
	case TypeSHA256:
		return "sha256"
	case TypeIP:
		return "ip"
	case TypeIPPort:
		return "ip:port"
	case TypeDomain:
		return "domain"
	case TypeURL:
		return "url"
	default:
		return "unknown"
	}
}

// IsHash reports whether t is one of the file hash types.
func (t Type) IsHash() bool { return t == TypeMD5 || t == TypeSHA1 || t == TypeSHA256 }

// Indicator is a single normalized IOC from a feed.
type Indicator struct {
	Type       Type
	Value      string // normalized value (lowercase hex, canonical IP, lowercase host, normalized URL)
	Provider   string // human-readable feed name, e.g. "abuse.ch ThreatFox"
	ID         string // provider-specific identifier, if any
	ThreatType string // e.g. botnet_cc, payload_delivery, malware_download
	Malware    string // malware family (printable)
	Confidence int    // 0-100
	FirstSeen  time.Time
	Reference  string
	Tags       []string
}

// ECSType returns the Elastic Common Schema threat.indicator.type value.
func (i *Indicator) ECSType() string {
	switch i.Type {
	case TypeMD5, TypeSHA1, TypeSHA256:
		return "file"
	case TypeIP, TypeIPPort:
		if a, err := netip.ParseAddrPort(i.Value); err == nil {
			if a.Addr().Is4() {
				return "ipv4-addr"
			}
			return "ipv6-addr"
		}
		if a, err := netip.ParseAddr(i.Value); err == nil && a.Is4() {
			return "ipv4-addr"
		}
		return "ipv6-addr"
	case TypeDomain:
		return "domain-name"
	case TypeURL:
		return "url"
	default:
		return "unknown"
	}
}
