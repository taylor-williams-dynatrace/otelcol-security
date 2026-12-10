package threatintelprocessor

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/collector/config/configopaque"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

// abuse.ch asks that exports are not fetched more often than every 5 minutes.
const minAbuseCHInterval = 5 * time.Minute

// Config is the processor configuration.
type Config struct {
	// AbuseCHAuthKey is the default Auth-Key for all abuse.ch providers.
	// Use ${env:ABUSECH_AUTH_KEY} rather than a literal value.
	AbuseCHAuthKey configopaque.String `mapstructure:"abusech_auth_key"`

	Providers ProvidersConfig `mapstructure:"providers"`
	Fields    FieldsConfig    `mapstructure:"fields"`
	Allowlist AllowlistConfig `mapstructure:"allowlist"`
	HTTP      HTTPConfig      `mapstructure:"http"`

	// MinConfidence ignores indicators below this confidence (0-100).
	MinConfidence int `mapstructure:"min_confidence"`
	// MatchSubdomains lets an indicator for evil.com match a.b.evil.com.
	MatchSubdomains bool `mapstructure:"match_subdomains"`
	// DeriveFromURLs also checks the host of every URL field against the
	// domain/IP indicators.
	DeriveFromURLs bool `mapstructure:"derive_from_urls"`
	// InitialLoadTimeout makes Start wait (up to this long) for the first
	// fetch of every provider, so the pipeline never runs with an empty
	// store. 0 starts immediately and loads in the background.
	InitialLoadTimeout time.Duration `mapstructure:"initial_load_timeout"`
}

type ProvidersConfig struct {
	ThreatFox     ThreatFoxConfig    `mapstructure:"threatfox"`
	URLhaus       ExportConfig       `mapstructure:"urlhaus"`
	MalwareBazaar ExportConfig       `mapstructure:"malwarebazaar"`
	Files         []FileProviderConf `mapstructure:"files"`
}

type ThreatFoxConfig struct {
	Enabled         bool                `mapstructure:"enabled"`
	AuthKey         configopaque.String `mapstructure:"auth_key"`
	Endpoint        string              `mapstructure:"endpoint"`
	InitialDays     int                 `mapstructure:"initial_days"`
	RefreshDays     int                 `mapstructure:"refresh_days"`
	RefreshInterval time.Duration       `mapstructure:"refresh_interval"`
	Retention       time.Duration       `mapstructure:"retention"`
}

type ExportConfig struct {
	Enabled         bool                `mapstructure:"enabled"`
	AuthKey         configopaque.String `mapstructure:"auth_key"`
	URL             string              `mapstructure:"url"`
	RefreshInterval time.Duration       `mapstructure:"refresh_interval"`
	Confidence      int                 `mapstructure:"confidence"`
	OnlineOnly      bool                `mapstructure:"online_only"` // URLhaus only
}

type FileProviderConf struct {
	Name            string        `mapstructure:"name"`
	Path            string        `mapstructure:"path"`
	RefreshInterval time.Duration `mapstructure:"refresh_interval"`
	Confidence      int           `mapstructure:"confidence"`
}

// FieldsConfig lists where to look for observables. Paths may be flat
// attribute keys, nested paths (attributes or map bodies), or prefixed with
// "attributes." / "body." to restrict scope. Bare keys without dots are also
// searched for anywhere in nested data.
type FieldsConfig struct {
	Hashes   []string `mapstructure:"hashes"`
	IPs      []string `mapstructure:"ips"`
	Domains  []string `mapstructure:"domains"`
	URLs     []string `mapstructure:"urls"`
	ScanBody bool     `mapstructure:"scan_body"`
}

type AllowlistConfig struct {
	CIDRs   []string `mapstructure:"cidrs"`
	Domains []string `mapstructure:"domains"`
	Hashes  []string `mapstructure:"hashes"`
}

type HTTPConfig struct {
	Timeout          time.Duration `mapstructure:"timeout"`
	MaxDownloadBytes int64         `mapstructure:"max_download_bytes"`
	UserAgent        string        `mapstructure:"user_agent"`
}

func (c *Config) authKey(override configopaque.String) string {
	if override != "" {
		return string(override)
	}
	return string(c.AbuseCHAuthKey)
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	var errs []error
	p := c.Providers
	enabled := len(p.Files)

	if p.ThreatFox.Enabled {
		enabled++
		tf := p.ThreatFox
		if c.authKey(tf.AuthKey) == "" {
			errs = append(errs, errors.New("providers.threatfox: auth_key or abusech_auth_key is required"))
		}
		if tf.InitialDays < 1 || tf.InitialDays > 7 || tf.RefreshDays < 1 || tf.RefreshDays > 7 {
			errs = append(errs, errors.New("providers.threatfox: initial_days and refresh_days must be between 1 and 7"))
		}
		if tf.RefreshInterval < minAbuseCHInterval {
			errs = append(errs, fmt.Errorf("providers.threatfox: refresh_interval must be >= %s", minAbuseCHInterval))
		}
		if !strings.HasPrefix(tf.Endpoint, "https://") {
			errs = append(errs, errors.New("providers.threatfox: endpoint must be an https:// URL"))
		}
		if tf.Retention < 0 {
			errs = append(errs, errors.New("providers.threatfox: retention must not be negative"))
		}
	}
	for name, e := range map[string]ExportConfig{"urlhaus": p.URLhaus, "malwarebazaar": p.MalwareBazaar} {
		if !e.Enabled {
			continue
		}
		enabled++
		if c.authKey(e.AuthKey) == "" {
			errs = append(errs, fmt.Errorf("providers.%s: auth_key or abusech_auth_key is required", name))
		}
		if !strings.HasPrefix(e.URL, "https://") {
			errs = append(errs, fmt.Errorf("providers.%s: url must be an https:// URL", name))
		}
		if e.RefreshInterval < minAbuseCHInterval {
			errs = append(errs, fmt.Errorf("providers.%s: refresh_interval must be >= %s", name, minAbuseCHInterval))
		}
		if e.Confidence < 0 || e.Confidence > 100 {
			errs = append(errs, fmt.Errorf("providers.%s: confidence must be between 0 and 100", name))
		}
	}
	seen := map[string]bool{}
	for i, f := range p.Files {
		if f.Name == "" || f.Path == "" {
			errs = append(errs, fmt.Errorf("providers.files[%d]: name and path are required", i))
		}
		if seen[f.Name] {
			errs = append(errs, fmt.Errorf("providers.files[%d]: duplicate name %q", i, f.Name))
		}
		seen[f.Name] = true
		if f.RefreshInterval <= 0 {
			errs = append(errs, fmt.Errorf("providers.files[%d]: refresh_interval must be > 0", i))
		}
		if f.Confidence < 0 || f.Confidence > 100 {
			errs = append(errs, fmt.Errorf("providers.files[%d]: confidence must be between 0 and 100", i))
		}
	}
	if enabled == 0 {
		errs = append(errs, errors.New("at least one provider must be enabled"))
	}
	if c.MinConfidence < 0 || c.MinConfidence > 100 {
		errs = append(errs, errors.New("min_confidence must be between 0 and 100"))
	}
	f := c.Fields
	if len(f.Hashes)+len(f.IPs)+len(f.Domains)+len(f.URLs) == 0 && !f.ScanBody {
		errs = append(errs, errors.New("fields: configure at least one field or enable scan_body"))
	}
	for _, path := range append(append(append(append([]string{}, f.Hashes...), f.IPs...), f.Domains...), f.URLs...) {
		if strings.TrimSpace(path) == "" || strings.Contains(path, "..") || strings.HasSuffix(path, ".") {
			errs = append(errs, fmt.Errorf("fields: invalid path %q", path))
		}
	}
	if _, err := ioc.NewAllowlist(c.Allowlist.CIDRs, c.Allowlist.Domains, c.Allowlist.Hashes); err != nil {
		errs = append(errs, err)
	}
	if c.HTTP.Timeout <= 0 {
		errs = append(errs, errors.New("http.timeout must be > 0"))
	}
	if c.HTTP.MaxDownloadBytes <= 0 {
		errs = append(errs, errors.New("http.max_download_bytes must be > 0"))
	}
	return errors.Join(errs...)
}
