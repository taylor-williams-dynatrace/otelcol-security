package extract

import (
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

const (
	sha256 = "b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7"
	md5    = "5b7e82e051ade4b14d163eea2a17bf8b"
	sha1   = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
	imp    = "f34d5f2d4577ed6d9ceec516c1f5a744"
)

func defaultExtractor(scan bool) *Extractor {
	return New(Config{
		HashFields:    []string{"file.hash.sha256", "file.hash.md5", "Hashes"},
		NetworkFields: []string{"destination.ip", "DestinationIp", "dns.question.name"},
		URLFields:     []string{"url.full"},
		ScanBody:      scan,
	})
}

func values(cs []Candidate, k Kind) []string {
	var out []string
	for _, c := range cs {
		if c.Kind == k {
			out = append(out, c.Value)
		}
	}
	return out
}

func has(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestFlatAttributes(t *testing.T) {
	attrs := pcommon.NewMap()
	attrs.PutStr("file.hash.sha256", sha256)
	attrs.PutStr("destination.ip", "45.9.20.10")
	attrs.PutStr("url.full", "http://bad.example.net/payload.exe")
	attrs.PutStr("dns.question.name", "evil-c2.example")

	cs := defaultExtractor(false).Extract(attrs, pcommon.NewValueEmpty(), nil)
	if h := values(cs, KindHash); len(h) != 1 || h[0] != sha256 {
		t.Errorf("hashes = %v", h)
	}
	if n := values(cs, KindNetwork); len(n) != 2 || !has(n, "45.9.20.10") || !has(n, "evil-c2.example") {
		t.Errorf("network = %v", n)
	}
	if u := values(cs, KindURL); len(u) != 1 {
		t.Errorf("urls = %v", u)
	}
	for _, c := range cs {
		if c.Kind == KindHash && c.Field != "file.hash.sha256" {
			t.Errorf("field provenance wrong: %+v", c)
		}
	}
}

func TestNestedBodyMap(t *testing.T) {
	body := pcommon.NewValueMap()
	file := body.Map().PutEmptyMap("file")
	file.PutEmptyMap("hash").PutStr("md5", md5)
	// mixed flat+nested: {"destination": {"ip": ...}} and {"url": {"full": ...}}
	body.Map().PutEmptyMap("destination").PutStr("ip", "185.220.101.5")
	body.Map().PutStr("url.full", "https://evil.example/x")

	cs := defaultExtractor(false).Extract(pcommon.NewMap(), body, nil)
	if h := values(cs, KindHash); len(h) != 1 || h[0] != md5 {
		t.Errorf("hashes = %v", h)
	}
	if n := values(cs, KindNetwork); len(n) != 1 || n[0] != "185.220.101.5" {
		t.Errorf("network = %v", n)
	}
	if u := values(cs, KindURL); len(u) != 1 || u[0] != "https://evil.example/x" {
		t.Errorf("urls = %v", u)
	}
}

func TestSysmonHashesDeepSearch(t *testing.T) {
	body := pcommon.NewValueMap()
	ed := body.Map().PutEmptyMap("event_data")
	ed.PutStr("Hashes", "SHA1="+sha1+",MD5="+md5+",SHA256="+sha256+",IMPHASH="+imp)

	cs := defaultExtractor(false).Extract(pcommon.NewMap(), body, nil)
	h := values(cs, KindHash)
	if len(h) != 3 || !has(h, sha1) || !has(h, md5) || !has(h, sha256) {
		t.Fatalf("hashes = %v", h)
	}
	if has(h, imp) {
		t.Fatal("IMPHASH must not be treated as a file hash")
	}
}

func TestNameValueArrays(t *testing.T) {
	// Windows event XML rendered as name/value pairs.
	body := pcommon.NewValueMap()
	data := body.Map().PutEmptyMap("EventData").PutEmptySlice("Data")
	el := data.AppendEmpty().SetEmptyMap()
	el.PutStr("Name", "DestinationIp")
	el.PutStr("#text", "45.9.20.10")
	el2 := data.AppendEmpty().SetEmptyMap()
	el2.PutStr("Name", "Image")
	el2.PutStr("#text", `C:\Windows\System32\rundll32.exe`)

	cs := defaultExtractor(false).Extract(pcommon.NewMap(), body, nil)
	if n := values(cs, KindNetwork); len(n) != 1 || n[0] != "45.9.20.10" {
		t.Fatalf("network = %v", n)
	}
}

func TestSliceValuesAndDedup(t *testing.T) {
	attrs := pcommon.NewMap()
	s := attrs.PutEmptySlice("destination.ip")
	s.AppendEmpty().SetStr("8.8.4.4")
	s.AppendEmpty().SetStr("8.8.4.4")
	s.AppendEmpty().SetStr("1.1.1.1")
	attrs.PutStr("DestinationIp", "1.1.1.1") // same value via another field

	cs := defaultExtractor(false).Extract(attrs, pcommon.NewValueEmpty(), nil)
	if n := values(cs, KindNetwork); len(n) != 2 {
		t.Fatalf("expected deduped network candidates, got %v", n)
	}
}

func TestScopes(t *testing.T) {
	e := New(Config{HashFields: []string{"attributes.sha256", "body.sha256"}})
	attrs := pcommon.NewMap()
	attrs.PutStr("sha256", sha256)
	body := pcommon.NewValueMap()
	body.Map().PutStr("sha256", md5+md5) // 64 hex chars, different value

	cs := e.Extract(attrs, body, nil)
	if h := values(cs, KindHash); len(h) != 2 {
		t.Fatalf("expected one hash from each scope, got %v", h)
	}
}

func TestBodyScan(t *testing.T) {
	body := pcommon.NewValueStr("proc=evil.exe sha256=" + sha256 + " connected to 45.9.20.10:443 after GET http://bad.example.net/payload.exe.")
	cs := defaultExtractor(true).Extract(pcommon.NewMap(), body, nil)
	if !has(values(cs, KindHash), sha256) {
		t.Errorf("scan missed hash: %+v", cs)
	}
	if !has(values(cs, KindNetwork), "45.9.20.10:443") {
		t.Errorf("scan missed ip:port: %+v", cs)
	}
	if !has(values(cs, KindURL), "http://bad.example.net/payload.exe") {
		t.Errorf("scan missed/garbled URL: %+v", cs)
	}
	if cs := defaultExtractor(false).Extract(pcommon.NewMap(), body, nil); len(cs) != 0 {
		t.Errorf("scan disabled but got %+v", cs)
	}
}

func BenchmarkExtractFlat(b *testing.B) {
	e := defaultExtractor(false)
	attrs := pcommon.NewMap()
	attrs.PutStr("file.hash.sha256", sha256)
	attrs.PutStr("destination.ip", "45.9.20.10")
	attrs.PutStr("process.command_line", "rundll32.exe foo.dll,Start")
	body := pcommon.NewValueEmpty()
	buf := make([]Candidate, 0, 8)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		buf = e.Extract(attrs, body, buf[:0])
	}
}
