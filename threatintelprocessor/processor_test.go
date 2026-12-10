package threatintelprocessor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/feeds"
	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

const (
	evilSHA256 = "b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7"
	evilSHA1   = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
	evilMD5    = "5b7e82e051ade4b14d163eea2a17bf8b"
)

func writeIOCFile(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "iocs.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func testConfig(t *testing.T, iocPath string) *Config {
	t.Helper()
	cfg := createDefaultConfig().(*Config)
	cfg.Providers.Files = []FileProviderConf{{Name: "test", Path: iocPath, RefreshInterval: time.Hour, Confidence: 80}}
	cfg.InitialLoadTimeout = 5 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config invalid: %v", err)
	}
	return cfg
}

func consume(t *testing.T, cfg *Config, ld plog.Logs) plog.LogRecordSlice {
	t.Helper()
	ctx := context.Background()
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(ctx, processortest.NewNopSettings(componentType), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	}()
	if err := p.ConsumeLogs(ctx, ld); err != nil {
		t.Fatal(err)
	}
	all := sink.AllLogs()
	if len(all) != 1 {
		t.Fatalf("expected 1 batch, got %d", len(all))
	}
	return all[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
}

// endpointBatch builds four records in different endpoint-log shapes.
func endpointBatch() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("host.name", "WS-0423")
	lrs := rl.ScopeLogs().AppendEmpty().LogRecords()

	// 0: Sysmon process-create (Event ID 1) parsed into a map body.
	sysmon := lrs.AppendEmpty()
	ed := sysmon.Body().SetEmptyMap().PutEmptyMap("event_data")
	ed.PutStr("Image", `C:\Users\jdoe\AppData\Local\Temp\invoice.exe`)
	ed.PutStr("Hashes", "SHA1="+evilSHA1+",MD5="+evilMD5+",SHA256="+evilSHA256+",IMPHASH=F34D5F2D4577ED6D9CEEC516C1F5A744")

	// 1: Network connection with flat semconv attributes; feed lists ip:port.
	conn := lrs.AppendEmpty()
	conn.Attributes().PutStr("destination.ip", "45.9.20.10")
	conn.Attributes().PutInt("destination.port", 443)

	// 2: Proxy/URL log hitting a subdomain of a listed C2 domain.
	web := lrs.AppendEmpty()
	web.Attributes().PutStr("url.full", "https://cdn.evil-c2.example/beacon?id=1")

	// 3: Benign file event.
	benign := lrs.AppendEmpty()
	benign.Attributes().PutStr("file.hash.sha256", strings.Repeat("0", 64))
	benign.Attributes().PutStr("destination.ip", "10.0.0.5")
	return ld
}

func getStr(t *testing.T, m pcommon.Map, k string) string {
	t.Helper()
	v, ok := m.Get(k)
	if !ok {
		t.Fatalf("missing attribute %q in %v", k, m.AsRaw())
	}
	return v.AsString()
}

func TestProcessorTagsEndpointLogs(t *testing.T) {
	path := writeIOCFile(t,
		"# test intel",
		evilSHA256+" AgentTesla",
		"45.9.20.10:443 Cobalt Strike",
		"evil-c2.example",
		"10.0.0.5", // private: must be dropped by the builder
	)
	lrs := consume(t, testConfig(t, path), endpointBatch())

	sys := lrs.At(0).Attributes()
	if getStr(t, sys, attrDetected) != "true" ||
		getStr(t, sys, attrIndType) != "file" ||
		getStr(t, sys, attrIndValue) != evilSHA256 ||
		getStr(t, sys, attrSoftwareName) != "AgentTesla" ||
		getStr(t, sys, attrMatchedAtomic) != evilSHA256 ||
		getStr(t, sys, attrIndProvider) != "file:test" {
		t.Errorf("sysmon record not tagged correctly: %v", sys.AsRaw())
	}

	conn := lrs.At(1).Attributes()
	if getStr(t, conn, attrIndType) != "ipv4-addr" || getStr(t, conn, attrIndValue) != "45.9.20.10:443" ||
		getStr(t, conn, attrMatchedField) != "destination.ip" {
		t.Errorf("connection record not tagged correctly: %v", conn.AsRaw())
	}

	web := lrs.At(2).Attributes()
	if getStr(t, web, attrIndType) != "domain-name" || getStr(t, web, attrIndValue) != "evil-c2.example" ||
		getStr(t, web, attrMatchedField) != "url.full" {
		t.Errorf("url record not tagged via derived host: %v", web.AsRaw())
	}

	if _, ok := lrs.At(3).Attributes().Get(attrDetected); ok {
		t.Errorf("benign record was tagged: %v", lrs.At(3).Attributes().AsRaw())
	}
}

func TestProcessorRespectsMinConfidenceAndAllowlist(t *testing.T) {
	path := writeIOCFile(t, evilSHA256, "45.9.20.10:443", "evil-c2.example")

	cfg := testConfig(t, path)
	cfg.MinConfidence = 90 // file provider confidence is 80
	lrs := consume(t, cfg, endpointBatch())
	for i := 0; i < lrs.Len(); i++ {
		if _, ok := lrs.At(i).Attributes().Get(attrDetected); ok {
			t.Errorf("record %d tagged despite min_confidence", i)
		}
	}

	cfg = testConfig(t, path)
	cfg.Allowlist = AllowlistConfig{CIDRs: []string{"45.9.20.0/24"}, Domains: []string{"evil-c2.example"}}
	lrs = consume(t, cfg, endpointBatch())
	if _, ok := lrs.At(0).Attributes().Get(attrDetected); !ok {
		t.Error("hash match should still fire")
	}
	if _, ok := lrs.At(1).Attributes().Get(attrDetected); ok {
		t.Error("allowlisted CIDR should not match")
	}
	if _, ok := lrs.At(2).Attributes().Get(attrDetected); ok {
		t.Error("allowlisted domain should not match")
	}
}

func TestProcessorPassThroughWithNoIndicators(t *testing.T) {
	path := writeIOCFile(t, "# empty")
	lrs := consume(t, testConfig(t, path), endpointBatch())
	if lrs.Len() != 4 {
		t.Fatalf("records dropped: %d", lrs.Len())
	}
	for i := 0; i < lrs.Len(); i++ {
		if _, ok := lrs.At(i).Attributes().Get(attrDetected); ok {
			t.Errorf("record %d tagged with empty store", i)
		}
	}
}

// flakyProvider fails a set number of times, then succeeds.
type flakyProvider struct{ fails atomic.Int32 }

func (f *flakyProvider) Name() string            { return "flaky" }
func (f *flakyProvider) Interval() time.Duration { return time.Hour }
func (f *flakyProvider) Fetch(context.Context) ([]ioc.Indicator, error) {
	if f.fails.Add(-1) >= 0 {
		return nil, errors.New("simulated outage")
	}
	return []ioc.Indicator{{Type: ioc.TypeDomain, Value: "evil-c2.example", Provider: "flaky", Confidence: 80}}, nil
}

func TestFailedFetchRetriesWithBackoff(t *testing.T) {
	cfg := testConfig(t, writeIOCFile(t, "# unused"))
	p, err := newProcessor(cfg, processortest.NewNopSettings(componentType))
	if err != nil {
		t.Fatal(err)
	}
	fp := &flakyProvider{}
	fp.fails.Store(3)
	p.providers = []feeds.Provider{fp} // interval is 1h: only retries can load it in time
	p.minRetry = 10 * time.Millisecond

	ctx := context.Background()
	if err := p.start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.shutdown(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for p.store.Load().Len() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("provider never recovered; retry backoff not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDefaultConfigValidation(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at least one provider") {
		t.Fatalf("default config should require a provider, got %v", err)
	}

	cfg.Providers.ThreatFox.Enabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth_key") {
		t.Fatalf("threatfox without key should fail, got %v", err)
	}

	cfg.AbuseCHAuthKey = "key"
	cfg.Providers.URLhaus.Enabled = true
	cfg.Providers.MalwareBazaar.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("shared key should satisfy all abuse.ch providers: %v", err)
	}

	cfg.Providers.URLhaus.RefreshInterval = time.Minute
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "refresh_interval") {
		t.Fatalf("sub-5m interval should fail, got %v", err)
	}
	cfg.Providers.URLhaus.RefreshInterval = 15 * time.Minute

	cfg.Allowlist.CIDRs = []string{"not-a-cidr"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("bad allowlist should fail, got %v", err)
	}
}

func TestAuthKeyOverride(t *testing.T) {
	cfg := createDefaultConfig().(*Config)
	cfg.AbuseCHAuthKey = "shared"
	if got := cfg.authKey(""); got != "shared" {
		t.Errorf("got %q", got)
	}
	if got := cfg.authKey("specific"); got != "specific" {
		t.Errorf("got %q", got)
	}
}

func BenchmarkProcessLogs(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "iocs.txt")
	var sb strings.Builder
	for i := 0; i < 50000; i++ { // synthetic indicator set
		fmt.Fprintf(&sb, "%064x\n", i+1)
	}
	sb.WriteString(evilSHA256 + "\n45.9.20.10:443\nevil-c2.example\n")
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	cfg := createDefaultConfig().(*Config)
	cfg.Providers.Files = []FileProviderConf{{Name: "bench", Path: path, RefreshInterval: time.Hour, Confidence: 80}}
	cfg.InitialLoadTimeout = 10 * time.Second
	ctx := context.Background()
	p, err := NewFactory().CreateLogs(ctx, processortest.NewNopSettings(componentType), cfg, consumertest.NewNop())
	if err != nil {
		b.Fatal(err)
	}
	if err := p.Start(ctx, componenttest.NewNopHost()); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = p.Shutdown(ctx) }()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := p.ConsumeLogs(ctx, endpointBatch()); err != nil {
			b.Fatal(err)
		}
	}
}
