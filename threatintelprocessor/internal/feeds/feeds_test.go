package feeds

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

const testKey = "s3cr3t-key/with+chars"

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countByType(inds []ioc.Indicator) map[ioc.Type]int {
	m := map[ioc.Type]int{}
	for _, i := range inds {
		m[i.Type]++
	}
	return m
}

func TestThreatFoxFetchAccumulatesAndPrunes(t *testing.T) {
	var calls atomic.Int32
	fixture := readTestdata(t, "threatfox_get_iocs.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Auth-Key") != testKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		n := calls.Add(1)
		wantDays := float64(1)
		if n == 1 {
			wantDays = 7
		}
		if req["query"] != "get_iocs" || req["days"] != wantDays {
			t.Errorf("call %d: unexpected request %v", n, req)
		}
		if n == 1 {
			_, _ = w.Write(fixture)
			return
		}
		_, _ = io.WriteString(w, `{"query_status":"ok","data":[{"id":"999","ioc":"new-c2.example","threat_type":"botnet_cc","ioc_type":"domain","malware_printable":"Remcos","confidence_level":100,"first_seen":"2026-12-09 08:00:00 UTC","reference":null,"tags":null}]}`)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tf := NewThreatFox(ThreatFoxConfig{
		Endpoint: srv.URL, AuthKey: testKey, InitialDays: 7, RefreshDays: 1,
		Retention: 30 * 24 * time.Hour, Now: func() time.Time { return now },
	})

	inds, err := tf.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := countByType(inds)
	// testdata: 1 ip:port, 1 domain, 1 url, 1 sha256, 1 md5, 1 unsupported type, 1 expired (> retention)
	want := map[ioc.Type]int{ioc.TypeIPPort: 1, ioc.TypeDomain: 1, ioc.TypeURL: 1, ioc.TypeSHA256: 1, ioc.TypeMD5: 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("type %v: got %d want %d (all=%v)", k, got[k], v, got)
		}
	}
	for _, i := range inds {
		if i.Type == ioc.TypeIPPort {
			if i.Malware != "Cobalt Strike" || i.Confidence != 75 || i.Provider != "abuse.ch ThreatFox" {
				t.Errorf("unexpected ip:port indicator %+v", i)
			}
			if i.Reference != "https://threatfox.abuse.ch/ioc/12/" {
				t.Errorf("expected generated reference, got %q", i.Reference)
			}
		}
	}

	inds2, err := tf.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inds2) != len(inds)+1 {
		t.Fatalf("expected accumulation: first=%d second=%d", len(inds), len(inds2))
	}
}

func TestThreatFoxNoResultAndError(t *testing.T) {
	var body atomic.Value
	body.Store(`{"query_status":"no_result","data":"Your search did not yield any results"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	defer srv.Close()
	tf := NewThreatFox(ThreatFoxConfig{Endpoint: srv.URL, AuthKey: testKey})
	inds, err := tf.Fetch(context.Background())
	if err != nil || len(inds) != 0 {
		t.Fatalf("no_result: got %d, %v", len(inds), err)
	}

	body.Store(`{"query_status":"illegal_auth_key"}`)
	if _, err := NewThreatFox(ThreatFoxConfig{Endpoint: srv.URL, AuthKey: testKey}).Fetch(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "illegal_auth_key") {
		t.Fatalf("expected query_status error, got %v", err)
	}
}

func TestURLhausExportConditionalAndOnlineOnly(t *testing.T) {
	csvBody := readTestdata(t, "urlhaus_recent.csv")
	var sawKeyInPath atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.EscapedPath(), "s3cr3t-key%2Fwith+chars") {
			sawKeyInPath.Store(true)
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(csvBody)
	}))
	defer srv.Close()

	p := NewURLhaus(ExportConfig{URL: srv.URL + "/v2/files/exports/{auth_key}/recent.csv", AuthKey: testKey, Confidence: 75})
	inds, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sawKeyInPath.Load() {
		t.Error("auth key was not placed (escaped) in the URL path")
	}
	if len(inds) != 3 {
		t.Fatalf("got %d URL indicators, want 3", len(inds))
	}
	first := inds[0]
	if first.Type != ioc.TypeURL || first.ThreatType != "malware_download" || first.Confidence != 75 ||
		first.Reference == "" || len(first.Tags) != 2 || first.FirstSeen.IsZero() {
		t.Errorf("unexpected first indicator %+v", first)
	}
	if _, err := p.Fetch(context.Background()); !errors.Is(err, ErrNotModified) {
		t.Fatalf("expected ErrNotModified on second fetch, got %v", err)
	}

	online := NewURLhaus(ExportConfig{URL: srv.URL + "/{auth_key}/recent.csv", AuthKey: testKey, OnlineOnly: true})
	inds, err = online.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 2 {
		t.Fatalf("online_only: got %d want 2", len(inds))
	}
}

func TestMalwareBazaarZippedExport(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("full.csv")
	_, _ = w.Write(readTestdata(t, "malwarebazaar_recent.csv"))
	_ = zw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	p := NewMalwareBazaar(ExportConfig{URL: srv.URL + "/{auth_key}/full.csv.zip", AuthKey: testKey, Confidence: 90})
	inds, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := countByType(inds)
	if got[ioc.TypeSHA256] != 2 || got[ioc.TypeSHA1] != 2 || got[ioc.TypeMD5] != 2 {
		t.Fatalf("unexpected hash counts %v", got)
	}
	for _, i := range inds {
		if i.Value == "" || i.Confidence != 90 || !strings.HasPrefix(i.Reference, "https://bazaar.abuse.ch/sample/") {
			t.Errorf("bad indicator %+v", i)
		}
	}
	var families []string
	for _, i := range inds {
		if i.Type == ioc.TypeSHA256 {
			families = append(families, i.Malware)
		}
	}
	if !(contains(families, "AgentTesla") && contains(families, "")) {
		t.Errorf("expected signature AgentTesla and n/a->empty, got %v", families)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestAuthKeyNeverInErrors(t *testing.T) {
	// Nothing listens on port 1; the transport error embeds the full URL.
	p := NewURLhaus(ExportConfig{URL: "http://127.0.0.1:1/v2/files/exports/{auth_key}/recent.csv", AuthKey: testKey})
	_, err := p.Fetch(context.Background())
	if err == nil {
		t.Fatal("expected connection error")
	}
	for _, s := range []string{testKey, "s3cr3t-key%2Fwith+chars", "s3cr3t"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks credential %q: %v", s, err)
		}
	}
}

func TestExportGeneratedAt(t *testing.T) {
	cases := map[string]time.Time{
		"urlhaus_recent.csv":       time.Date(2026, 12, 9, 11, 55, 4, 0, time.UTC), // "(UTC)" form
		"malwarebazaar_recent.csv": time.Date(2026, 12, 9, 11, 55, 1, 0, time.UTC), // "UTC" form
	}
	for file, want := range cases {
		if got := exportGeneratedAt(readTestdata(t, file)); !got.Equal(want) {
			t.Errorf("%s: got %v want %v", file, got, want)
		}
	}
	if got := exportGeneratedAt([]byte("no header\n")); !got.IsZero() {
		t.Errorf("expected zero time, got %v", got)
	}

	body := readTestdata(t, "urlhaus_recent.csv")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	p := NewURLhaus(ExportConfig{URL: srv.URL + "/{auth_key}/recent.csv", AuthKey: testKey})
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	g, ok := p.(interface{ GeneratedAt() time.Time })
	if !ok || !g.GeneratedAt().Equal(cases["urlhaus_recent.csv"]) {
		t.Fatalf("provider GeneratedAt not exposed/set: ok=%v", ok)
	}
}

func TestCrossHostRedirectRefused(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Auth-Key") != "" || strings.Contains(r.Header.Get("Referer"), "s3cr3t") {
			leaked.Add(1)
		}
		_, _ = io.WriteString(w, `{"query_status":"ok","data":[]}`)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/v1/", http.StatusFound)
	}))
	defer origin.Close()

	_, err := NewThreatFox(ThreatFoxConfig{Endpoint: origin.URL, AuthKey: testKey}).Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refusing cross-host") {
		t.Fatalf("expected refused redirect, got %v", err)
	}
	if leaked.Load() != 0 {
		t.Fatal("credentials were sent to the redirect target")
	}
}

func TestHTTPStatusErrors(t *testing.T) {
	for code, want := range map[int]string{401: "credentials rejected", 410: "retired", 429: "rate limited", 500: "unexpected HTTP status"} {
		code := code
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		_, err := NewMalwareBazaar(ExportConfig{URL: srv.URL + "/{auth_key}/recent.csv", AuthKey: testKey}).Fetch(context.Background())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("HTTP %d: got %v, want %q", code, err, want)
		}
	}
}

func TestMaxBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
	}))
	defer srv.Close()
	p := NewURLhaus(ExportConfig{URL: srv.URL, HTTP: HTTPOptions{MaxBytes: 1024}})
	if _, err := p.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "max_download_bytes") {
		t.Fatalf("expected size limit error, got %v", err)
	}
}

func TestFileProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.txt")
	content := "# internal intel\n" +
		"b325c92fa540edeb89b95dbfd4400c1cb33599c66859a87aead820e568a2ebe7 Cobalt Strike\n" +
		"45.9.20.10:443\n\n" +
		"http://bad.example.net/x.exe\n" +
		"evil-c2.example\n" +
		"!!garbage!!\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	f := NewFile(FileConfig{Name: "local", Path: path, Confidence: 80})
	inds, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inds) != 4 {
		t.Fatalf("got %d indicators want 4: %+v", len(inds), inds)
	}
	if inds[0].Type != ioc.TypeSHA256 || inds[0].Malware != "Cobalt Strike" || inds[0].Provider != "file:local" {
		t.Errorf("unexpected first indicator %+v", inds[0])
	}
	if _, err := f.Fetch(context.Background()); !errors.Is(err, ErrNotModified) {
		t.Fatalf("expected ErrNotModified, got %v", err)
	}
}
