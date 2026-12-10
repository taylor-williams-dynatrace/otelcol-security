package feeds

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

// ExportConfig configures a CSV data-export provider (URLhaus, MalwareBazaar).
// The URL may contain {auth_key}, which is replaced with the escaped key:
//
//	https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv
//	https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv
//
// Zipped "full" dumps are also accepted and unzipped transparently.
type ExportConfig struct {
	URL        string
	AuthKey    string
	Interval   time.Duration
	Confidence int // abuse.ch exports carry no per-row confidence
	OnlineOnly bool
	HTTP       HTTPOptions
}

type csvExport struct {
	name        string
	cfg         ExportConfig
	http        *httpGetter
	parse       func(body []byte, cfg ExportConfig) ([]ioc.Indicator, error)
	generatedAt time.Time
}

func (c *csvExport) Name() string            { return c.name }
func (c *csvExport) Interval() time.Duration { return c.cfg.Interval }

// GeneratedAt is when abuse.ch generated the last successfully parsed
// export, from its "# Last updated:" header. Zero if unknown.
func (c *csvExport) GeneratedAt() time.Time { return c.generatedAt }

func (c *csvExport) Fetch(ctx context.Context) ([]ioc.Indicator, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, expandAuthKey(c.cfg.URL, c.cfg.AuthKey), nil)
	if err != nil {
		return nil, c.http.redact(err)
	}
	if c.cfg.AuthKey != "" && !strings.Contains(c.cfg.URL, "{auth_key}") {
		req.Header.Set("Auth-Key", c.cfg.AuthKey)
	}
	body, err := c.http.do(req, true)
	if err != nil {
		return nil, err
	}
	inds, err := c.parse(body, c.cfg)
	if err != nil {
		return nil, err
	}
	c.http.commit()
	c.generatedAt = exportGeneratedAt(body)
	return inds, nil
}

// NewURLhaus returns a provider for the URLhaus CSV export.
// Columns: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
func NewURLhaus(cfg ExportConfig) Provider {
	return &csvExport{name: "urlhaus", cfg: cfg, http: newHTTPGetter(cfg.HTTP, cfg.AuthKey), parse: parseURLhaus}
}

var urlhausHeader = []string{"id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"}

func parseURLhaus(body []byte, cfg ExportConfig) ([]ioc.Indicator, error) {
	var out []ioc.Indicator
	err := parseCSVExport(body, urlhausHeader, "url", func(r csvRow) {
		u := r.get("url")
		if u == "" {
			return
		}
		if cfg.OnlineOnly && r.get("url_status") != "online" {
			return
		}
		out = append(out, ioc.Indicator{
			Type:       ioc.TypeURL,
			Value:      u,
			Provider:   "abuse.ch URLhaus",
			ID:         r.get("id"),
			ThreatType: notNA(r.get("threat")),
			Confidence: cfg.Confidence,
			FirstSeen:  parseAbuseTime(r.get("dateadded")),
			Reference:  r.get("urlhaus_link"),
			Tags:       splitTags(r.get("tags")),
		})
	})
	return out, err
}

// NewMalwareBazaar returns a provider for the MalwareBazaar CSV export.
// Each sample yields SHA256, SHA1 and MD5 indicators.
// Columns: first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,
// file_type_guess,mime_type,signature,clamav,vtpercent,imphash,ssdeep,tlsh
func NewMalwareBazaar(cfg ExportConfig) Provider {
	return &csvExport{name: "malwarebazaar", cfg: cfg, http: newHTTPGetter(cfg.HTTP, cfg.AuthKey), parse: parseMalwareBazaar}
}

var malwareBazaarHeader = []string{
	"first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "reporter", "file_name",
	"file_type_guess", "mime_type", "signature", "clamav", "vtpercent", "imphash", "ssdeep", "tlsh",
}

func parseMalwareBazaar(body []byte, cfg ExportConfig) ([]ioc.Indicator, error) {
	var out []ioc.Indicator
	err := parseCSVExport(body, malwareBazaarHeader, "sha256_hash", func(r csvRow) {
		sha256 := r.get("sha256_hash")
		if sha256 == "" {
			return
		}
		base := ioc.Indicator{
			Provider:   "abuse.ch MalwareBazaar",
			ID:         sha256,
			ThreatType: "malware_sample",
			Malware:    notNA(r.get("signature")),
			Confidence: cfg.Confidence,
			FirstSeen:  parseAbuseTime(r.get("first_seen_utc")),
			Reference:  "https://bazaar.abuse.ch/sample/" + strings.ToLower(sha256) + "/",
		}
		if ft := notNA(r.get("file_type_guess")); ft != "" {
			base.Tags = []string{ft}
		}
		for _, h := range []struct {
			col string
			t   ioc.Type
		}{{"sha256_hash", ioc.TypeSHA256}, {"sha1_hash", ioc.TypeSHA1}, {"md5_hash", ioc.TypeMD5}} {
			if v := notNA(r.get(h.col)); v != "" {
				ind := base
				ind.Type, ind.Value = h.t, v
				out = append(out, ind)
			}
		}
	})
	return out, err
}
