package ioc

import (
	"net/netip"
	"testing"
	"time"
)

const (
	sha256Evil = "B325C92FA540EDEB89B95DBFD4400C1CB33599C66859A87AEAD820E568A2EBE7"
	md5Evil    = "5b7e82e051ade4b14d163eea2a17bf8b"
)

func TestNormalizeHash(t *testing.T) {
	cases := []struct {
		in   string
		want Type
		ok   bool
	}{
		{md5Evil, TypeMD5, true},
		{"da39a3ee5e6b4b0d3255bfef95601890afd80709", TypeSHA1, true},
		{sha256Evil, TypeSHA256, true},
		{" " + md5Evil + " ", TypeMD5, true},
		{"zz7e82e051ade4b14d163eea2a17bf8b", TypeUnknown, false},
		{"abc", TypeUnknown, false},
	}
	for _, c := range cases {
		_, got, ok := NormalizeHash(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeHash(%q) = %v,%v want %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"HTTP://Evil.COM:80/a/B?x=1#frag": "http://evil.com/a/B?x=1",
		"https://evil.com:443":            "https://evil.com/",
		"http://1.2.3.4:8080/x.exe":       "http://1.2.3.4:8080/x.exe",
		"http://user:pw@evil.com/p":       "http://evil.com/p",
	}
	for in, want := range cases {
		got, ok := NormalizeURL(in)
		if !ok || got != want {
			t.Errorf("NormalizeURL(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := NormalizeURL("evil.com/path"); ok {
		t.Error("expected scheme-less URL to be rejected")
	}
}

func TestDetect(t *testing.T) {
	cases := map[string]Type{
		md5Evil:                TypeMD5,
		sha256Evil:             TypeSHA256,
		"8.8.4.4":              TypeIP,
		"8.8.4.4:443":          TypeIPPort,
		"[2001:db8::1]:443":    TypeIPPort,
		"http://evil.com/x":    TypeURL,
		"evil.example.com":     TypeDomain,
		"not a valid anything": TypeUnknown,
	}
	for in, want := range cases {
		got, _ := Detect(in)
		if got != want {
			t.Errorf("Detect(%q) = %v want %v", in, got, want)
		}
	}
}

func buildStore(t *testing.T, allow *Allowlist, inds ...Indicator) *Store {
	t.Helper()
	b := NewBuilder(allow)
	for _, i := range inds {
		b.Add(i)
	}
	return b.Build()
}

func TestStoreLookups(t *testing.T) {
	s := buildStore(t, nil,
		Indicator{Type: TypeSHA256, Value: sha256Evil, Provider: "mb", Malware: "Emotet", Confidence: 90},
		Indicator{Type: TypeMD5, Value: md5Evil, Provider: "mb", Confidence: 90},
		Indicator{Type: TypeIPPort, Value: "45.9.20.10:443", Provider: "tf", Confidence: 75},
		Indicator{Type: TypeIP, Value: "185.220.101.5", Provider: "tf", Confidence: 50},
		Indicator{Type: TypeDomain, Value: "Evil-C2.com.", Provider: "tf", Confidence: 50},
		Indicator{Type: TypeURL, Value: "http://Bad.example.net/payload.exe", Provider: "uh", Confidence: 75},
	)

	if ind := s.LookupHash("b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7"); ind == nil || ind.Malware != "Emotet" {
		t.Fatalf("sha256 lookup failed: %+v", ind)
	}
	if s.LookupHash(md5Evil) == nil {
		t.Fatal("md5 lookup failed")
	}
	// ip:port indicator matches a bare IP and the exact pair
	if s.LookupAddr(netip.MustParseAddr("45.9.20.10")) == nil {
		t.Fatal("ip:port indicator should match bare IP")
	}
	if ind := s.LookupAddrPort(netip.MustParseAddrPort("45.9.20.10:443")); ind == nil || ind.Type != TypeIPPort {
		t.Fatalf("exact ip:port lookup failed: %+v", ind)
	}
	// IPv4-mapped IPv6 should still match
	if s.LookupAddr(netip.MustParseAddr("::ffff:185.220.101.5")) == nil {
		t.Fatal("v4-mapped lookup failed")
	}
	if s.LookupDomain("EVIL-C2.COM", false) == nil {
		t.Fatal("exact domain lookup failed")
	}
	if s.LookupDomain("cdn.evil-c2.com", false) != nil {
		t.Fatal("subdomain should not match when matchSubdomains=false")
	}
	if s.LookupDomain("a.cdn.evil-c2.com", true) == nil {
		t.Fatal("subdomain should match when matchSubdomains=true")
	}
	if s.LookupDomain("com", true) != nil || s.LookupDomain("other.com", true) != nil {
		t.Fatal("TLD walk must not match unrelated domains")
	}
	if s.LookupURL("http://bad.example.net:80/payload.exe") == nil {
		t.Fatal("normalized URL lookup failed")
	}
	if s.LookupURL("http://bad.example.net/other.exe") != nil {
		t.Fatal("different URL path must not match")
	}
}

func TestBuilderDropsNonPublicAndAllowlisted(t *testing.T) {
	allow, err := NewAllowlist([]string{"203.0.113.0/24", "198.51.100.7"}, []string{"corp.example"}, []string{md5Evil})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(allow)
	rejected := []Indicator{
		{Type: TypeIP, Value: "10.1.2.3"},
		{Type: TypeIP, Value: "127.0.0.1"},
		{Type: TypeIP, Value: "100.64.1.1"}, // CGNAT
		{Type: TypeIP, Value: "255.255.255.255"},
		{Type: TypeIPPort, Value: "192.168.1.1:80"},
		{Type: TypeIP, Value: "203.0.113.50"},
		{Type: TypeIP, Value: "198.51.100.7"},
		{Type: TypeDomain, Value: "files.corp.example"},
		{Type: TypeURL, Value: "https://dl.corp.example/tool.exe"},
		{Type: TypeMD5, Value: md5Evil},
		{Type: TypeDomain, Value: "not a domain"},
	}
	for _, i := range rejected {
		if b.Add(i) {
			t.Errorf("expected %v %q to be rejected", i.Type, i.Value)
		}
	}
	if b.Skipped != len(rejected) {
		t.Errorf("Skipped=%d want %d", b.Skipped, len(rejected))
	}
	if s := b.Build(); s.Len() != 0 {
		t.Errorf("store should be empty, has %d", s.Len())
	}
}

func TestBuilderKeepsHighestConfidence(t *testing.T) {
	now := time.Now()
	s := buildStore(t, nil,
		Indicator{Type: TypeIP, Value: "8.8.4.4", Provider: "low", Confidence: 25, FirstSeen: now},
		Indicator{Type: TypeIP, Value: "8.8.4.4", Provider: "high", Confidence: 100, FirstSeen: now.Add(-time.Hour)},
		Indicator{Type: TypeIP, Value: "8.8.4.4", Provider: "mid", Confidence: 50, FirstSeen: now},
	)
	if ind := s.LookupAddr(netip.MustParseAddr("8.8.4.4")); ind == nil || ind.Provider != "high" {
		t.Fatalf("expected highest-confidence indicator, got %+v", ind)
	}
}

func TestECSType(t *testing.T) {
	cases := []struct {
		ind  Indicator
		want string
	}{
		{Indicator{Type: TypeSHA256}, "file"},
		{Indicator{Type: TypeIP, Value: "8.8.8.8"}, "ipv4-addr"},
		{Indicator{Type: TypeIPPort, Value: "[2001:db8::1]:443"}, "ipv6-addr"},
		{Indicator{Type: TypeDomain}, "domain-name"},
		{Indicator{Type: TypeURL}, "url"},
	}
	for _, c := range cases {
		if got := c.ind.ECSType(); got != c.want {
			t.Errorf("ECSType(%v %q) = %q want %q", c.ind.Type, c.ind.Value, got, c.want)
		}
	}
}
