package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

// ThreatFoxConfig configures the ThreatFox Community API provider.
// API reference: https://threatfox.abuse.ch/api/ (query "get_iocs").
type ThreatFoxConfig struct {
	Endpoint    string        // default https://threatfox-api.abuse.ch/api/v1/
	AuthKey     string        // sent as the Auth-Key header
	InitialDays int           // 1-7, used for the first fetch
	RefreshDays int           // 1-7, used for subsequent fetches
	Interval    time.Duration // refresh interval
	Retention   time.Duration // how long accumulated IOCs are kept, by first_seen
	HTTP        HTTPOptions
	Now         func() time.Time // for tests; defaults to time.Now
}

// ThreatFox polls get_iocs and accumulates results. The API only returns
// IOCs first seen within the last 1-7 days, so the provider keeps its own
// rolling window (Retention) and returns the full accumulated set each time.
type ThreatFox struct {
	cfg  ThreatFoxConfig
	http *httpGetter

	mu     sync.Mutex
	loaded bool
	iocs   map[string]tfEntry // key: type|normalized value
}

type tfEntry struct {
	ind  ioc.Indicator
	seen time.Time // when we first fetched it; prunes IOCs with no first_seen
}

// tfKey dedupes on the normalized value so case-only differences in hashes
// and hosts collapse, while URL paths stay case-sensitive.
func tfKey(ind ioc.Indicator) string {
	v := strings.TrimSpace(ind.Value)
	switch {
	case ind.Type.IsHash():
		v = strings.ToLower(v)
	case ind.Type == ioc.TypeURL:
		if n, ok := ioc.NormalizeURL(v); ok {
			v = n
		}
	case ind.Type == ioc.TypeDomain:
		v = strings.ToLower(v)
	}
	return ind.Type.String() + "|" + v
}

// flexString accepts a JSON string or number.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	if string(b) == "null" {
		*f = ""
		return nil
	}
	*f = flexString(b)
	return nil
}

func NewThreatFox(cfg ThreatFoxConfig) *ThreatFox {
	if cfg.Endpoint == "" {
		cfg.Endpoint = "https://threatfox-api.abuse.ch/api/v1/"
	}
	if cfg.InitialDays <= 0 {
		cfg.InitialDays = 7
	}
	if cfg.RefreshDays <= 0 {
		cfg.RefreshDays = 1
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ThreatFox{cfg: cfg, http: newHTTPGetter(cfg.HTTP, cfg.AuthKey), iocs: map[string]tfEntry{}}
}

func (t *ThreatFox) Name() string            { return "threatfox" }
func (t *ThreatFox) Interval() time.Duration { return t.cfg.Interval }

type threatFoxResponse struct {
	QueryStatus string          `json:"query_status"`
	Data        json.RawMessage `json:"data"`
}

type threatFoxIOC struct {
	ID               flexString `json:"id"`
	IOC              string     `json:"ioc"`
	ThreatType       string     `json:"threat_type"`
	IOCType          string     `json:"ioc_type"`
	Malware          string     `json:"malware"`
	MalwarePrintable string     `json:"malware_printable"`
	ConfidenceLevel  flexString `json:"confidence_level"`
	FirstSeen        string     `json:"first_seen"`
	Reference        *string    `json:"reference"`
	Tags             []string   `json:"tags"`
}

func threatFoxType(s string) ioc.Type {
	switch s {
	case "ip:port":
		return ioc.TypeIPPort
	case "domain":
		return ioc.TypeDomain
	case "url":
		return ioc.TypeURL
	case "md5_hash":
		return ioc.TypeMD5
	case "sha1_hash":
		return ioc.TypeSHA1
	case "sha256_hash":
		return ioc.TypeSHA256
	default:
		return ioc.TypeUnknown
	}
}

func (t *ThreatFox) Fetch(ctx context.Context) ([]ioc.Indicator, error) {
	t.mu.Lock()
	days := t.cfg.RefreshDays
	if !t.loaded {
		days = t.cfg.InitialDays
	}
	t.mu.Unlock()

	reqBody, _ := json.Marshal(map[string]any{"query": "get_iocs", "days": days})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, t.http.redact(err)
	}
	req.Header.Set("Auth-Key", t.cfg.AuthKey)
	req.Header.Set("Content-Type", "application/json")

	body, err := t.http.do(req, false) // POST API: no conditional requests
	if err != nil {
		return nil, err
	}
	parsed, err := parseThreatFox(body)
	if err != nil {
		return nil, err
	}

	now := t.cfg.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ind := range parsed {
		k := tfKey(ind)
		seen := now
		if prev, ok := t.iocs[k]; ok {
			seen = prev.seen
		}
		t.iocs[k] = tfEntry{ind: ind, seen: seen}
	}
	if t.cfg.Retention > 0 {
		cutoff := now.Add(-t.cfg.Retention)
		for k, e := range t.iocs {
			age := e.ind.FirstSeen
			if age.IsZero() {
				age = e.seen
			}
			if age.Before(cutoff) {
				delete(t.iocs, k)
			}
		}
	}
	t.loaded = true
	out := make([]ioc.Indicator, 0, len(t.iocs))
	for _, e := range t.iocs {
		out = append(out, e.ind)
	}
	return out, nil
}

func parseThreatFox(body []byte) ([]ioc.Indicator, error) {
	var resp threatFoxResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decoding ThreatFox response: %w", err)
	}
	switch resp.QueryStatus {
	case "ok":
	case "no_result":
		return nil, nil
	default:
		return nil, fmt.Errorf("ThreatFox query_status=%q", resp.QueryStatus)
	}
	if d := bytes.TrimSpace(resp.Data); len(d) == 0 || d[0] != '[' {
		return nil, nil // data can be a message string when empty
	}
	var items []threatFoxIOC
	if err := json.Unmarshal(resp.Data, &items); err != nil {
		return nil, fmt.Errorf("decoding ThreatFox data: %w", err)
	}
	out := make([]ioc.Indicator, 0, len(items))
	for _, it := range items {
		typ := threatFoxType(it.IOCType)
		if typ == ioc.TypeUnknown {
			continue
		}
		conf, _ := strconv.Atoi(string(it.ConfidenceLevel))
		id := string(it.ID)
		ind := ioc.Indicator{
			Type:       typ,
			Value:      strings.TrimSpace(it.IOC),
			Provider:   "abuse.ch ThreatFox",
			ID:         id,
			ThreatType: it.ThreatType,
			Malware:    it.MalwarePrintable,
			Confidence: conf,
			FirstSeen:  parseAbuseTime(it.FirstSeen),
			Tags:       it.Tags,
		}
		if ind.Malware == "" {
			ind.Malware = it.Malware
		}
		if it.Reference != nil {
			ind.Reference = *it.Reference
		}
		if ind.Reference == "" && id != "" {
			ind.Reference = "https://threatfox.abuse.ch/ioc/" + id + "/"
		}
		out = append(out, ind)
	}
	return out, nil
}
