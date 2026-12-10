// Package threatintelprocessor matches endpoint log records against threat
// intelligence (abuse.ch ThreatFox, URLhaus, MalwareBazaar and local lists)
// and tags matches with threat.* attributes in flight.
package threatintelprocessor

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"
)

const typeStr = "threatintel"

var componentType = component.MustNewType(typeStr)

// NewFactory returns the processor factory.
func NewFactory() processor.Factory {
	return processor.NewFactory(
		componentType,
		createDefaultConfig,
		processor.WithLogs(createLogsProcessor, component.StabilityLevelDevelopment),
	)
}

func createDefaultConfig() component.Config {
	return &Config{
		Providers: ProvidersConfig{
			ThreatFox: ThreatFoxConfig{
				Endpoint:        "https://threatfox-api.abuse.ch/api/v1/",
				InitialDays:     7,
				RefreshDays:     1,
				RefreshInterval: 15 * time.Minute,
				Retention:       30 * 24 * time.Hour,
			},
			URLhaus: ExportConfig{
				// ~31 MB per download and abuse.ch serves it at ~280 KB/s
				// (observed), so refresh less often than the small feeds.
				URL:             "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
				RefreshInterval: 30 * time.Minute,
				Confidence:      75,
			},
			MalwareBazaar: ExportConfig{
				URL:             "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
				RefreshInterval: 15 * time.Minute,
				Confidence:      90,
			},
		},
		Fields: FieldsConfig{
			// OTel semconv / ECS first, then Sysmon/EDR-style names.
			Hashes: []string{
				"file.hash.sha256", "file.hash.sha1", "file.hash.md5",
				"process.hash.sha256", "process.hash.sha1", "process.hash.md5",
				"hash.sha256", "hash.sha1", "hash.md5",
				"sha256", "sha1", "md5", "Hashes", "SHA256", "MD5",
			},
			IPs: []string{
				"destination.ip", "destination.address", "server.address",
				"source.ip", "source.address", "client.address", "network.peer.address",
				"DestinationIp", "SourceIp", "RemoteAddress", "remote_address",
			},
			Domains: []string{
				"url.domain", "destination.domain", "dns.question.name",
				"QueryName", "DestinationHostname",
			},
			URLs: []string{"url.full", "url.original", "http.url", "Url", "URL"},
		},
		HTTP: HTTPConfig{
			Timeout:          300 * time.Second, // URLhaus recent.csv took ~2 min in testing
			MaxDownloadBytes: 256 << 20,
			UserAgent:        "otelcol-threatintelprocessor/0.1",
		},
		MatchSubdomains: true,
		DeriveFromURLs:  true,
	}
}

func createLogsProcessor(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	p, err := newProcessor(cfg.(*Config), set)
	if err != nil {
		return nil, err
	}
	return processorhelper.NewLogs(ctx, set, cfg, next, p.processLogs,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}),
		processorhelper.WithStart(p.start),
		processorhelper.WithShutdown(p.shutdown),
	)
}
