# Threat Intel Processor (`threatintel`)

| Status    |                          |
| --------- | ------------------------ |
| Stability | development: logs        |
| Feeds     | abuse.ch ThreatFox, URLhaus, MalwareBazaar; local files |

Matches endpoint log records against threat intelligence **in the pipeline,
before data reaches the backend**, and tags matches with `threat.*`
attributes. Downstream, a routing connector can send tagged records to a
security index or alerting pipeline.

```
filelog/windowseventlog ──► memory_limiter ──► threatintel ──► routing ──► Splunk (all)
                                                  ▲                    └──► Splunk security index (matches)
              ThreatFox / URLhaus / MalwareBazaar │ refreshed in background,
              local IOC files                     │ swapped atomically
```

## What it matches

| Observable | Sources | Examples of matched fields |
| --- | --- | --- |
| File hash (MD5/SHA1/SHA256) | MalwareBazaar, ThreatFox, files | `file.hash.sha256`, Sysmon `Hashes` (`SHA1=..,MD5=..,SHA256=..`; `IMPHASH` ignored) |
| IP / ip:port | ThreatFox (botnet C2 ip:port), files | `destination.ip`, `DestinationIp`, `server.address` |
| Domain (and subdomains) | ThreatFox, files | `dns.question.name`, `QueryName`, host of any URL field |
| URL | URLhaus, ThreatFox, files | `url.full`, `http.url` |

ThreatFox `ip:port` indicators also match on the IP alone, because endpoint
connection logs often store IP and port separately.

## Field lookup

Each field path is tried in this order:

1. Log attributes, as a flat key (`file.hash.sha256`) or a nested path (`{"file":{"hash":{"sha256":…}}}`), including mixed forms.
2. A map body, using the same rules. This covers JSON that the filelog `json_parser` parsed into the body.
3. For bare keys with no dots (`Hashes`, `DestinationIp`), a deep search of nested attributes and body, including
   name/value arrays such as `[{"Name":"DestinationIp","#text":"1.2.3.4"}]`. This lets Windows/Sysmon event
   shapes work without exact paths.

Prefix a path with `attributes.` or `body.` to limit where it's looked up. Set `fields.scan_body: true` to regex-scan
unstructured string bodies for hashes, IPv4 addresses and URLs. This catches more but costs CPU.

The defaults cover OTel semantic conventions, ECS and Sysmon names (see `createDefaultConfig` in `factory.go`).
Setting a list in config replaces the default for that list.

## Attributes added on match

| Attribute | Example |
| --- | --- |
| `threat.detected` | `true` |
| `threat.indicator.type` | `file`, `ipv4-addr`, `ipv6-addr`, `domain-name`, `url` (ECS values) |
| `threat.indicator.value` | `45.9.20.10:443` |
| `threat.indicator.provider` | `abuse.ch ThreatFox` |
| `threat.indicator.confidence` | `75` |
| `threat.indicator.threat_type` | `botnet_cc`, `payload_delivery`, `malware_download`, `malware_sample` |
| `threat.indicator.id` / `.reference` / `.first_seen` / `.tags` | feed metadata |
| `threat.software.name` | `Cobalt Strike` |
| `threat.matched.field` | `destination.ip` (which field matched) |
| `threat.matched.atomic` | the observed value |
| `threat.matched.count` | number of distinct observables in the record that matched |

When several observables match, the attributes describe the highest-confidence indicator.

## Configuration

See [`examples/collector-config.yaml`](examples/collector-config.yaml). Key settings:

| Key | Default | Notes |
| --- | --- | --- |
| `abusech_auth_key` | — | Shared Auth-Key for all abuse.ch providers. Use `${env:ABUSECH_AUTH_KEY}`. Each provider can override it with its own `auth_key`. |
| `providers.threatfox` | disabled | Polls `get_iocs`: `initial_days` (1–7) on start, then `refresh_days`. Keeps a rolling `retention` window (default 30d). |
| `providers.urlhaus` | disabled | CSV export. The default URL is `…/exports/{auth_key}/recent.csv` (URLs added in the last 30 days, ~31 MB). It refreshes every 30m by default because abuse.ch served it at ~280 KB/s in testing, so each download takes about 2 minutes. `online_only` filters out offline URLs. |
| `providers.malwarebazaar` | disabled | CSV export. The default `recent.csv` covers only **48 hours**. Use the hourly full dump for real hash coverage (zip files are handled automatically). |
| `providers.files[]` | — | Local lists, one IOC per line, with the type detected automatically and an optional malware name after it. For internal intel and offline demos. |
| `min_confidence` | 0 | Indicators below this confidence are not loaded. |
| `allowlist.{cidrs,domains,hashes}` | — | Never flag these. A domain also covers its subdomains. |
| `initial_load_timeout` | 0 | When set, `Start` waits up to this long for the first load of every feed. |
| `http.timeout` | 300s | Per request, including the body download. 60s was too short for URLhaus. |
| `http.max_download_bytes` | 256 MiB | Caps both the download and the unzipped size. |

`refresh_interval` must be at least 5m for abuse.ch feeds (their fair-use guidance). Private, loopback, link-local and
multicast IPs are always dropped from feeds to avoid false positives.

## Self-telemetry

- `otelcol.processor.threatintel.records.scanned`
- `otelcol.processor.threatintel.records.matched` (attributes `provider`, `indicator_type`)
- `otelcol.processor.threatintel.feed.errors` (attribute `provider`)
- `otelcol.processor.threatintel.indicators` (gauge)

When a feed fails, the processor keeps its last good data, logs a warning, and retries after 30s, 1m, 2m and so
on, up to the feed's normal interval. For export-based feeds, the "refreshed" log line includes `feed_generated_at`
and `feed_age` from the export's `# Last updated:` header. In testing, abuse.ch exports lagged 15–20 minutes behind
real time. For a newly published indicator, worst-case detection latency is that upstream lag plus the refresh
interval. Auth keys are removed from every error
message, including the ones from export URLs, which carry the key in the path. abuse.ch endpoints must be `https://`.
The HTTP client refuses cross-host and https→http redirects and strips `Referer`, so the key can't follow a redirect
to another host.

## Build and test

```sh
make deps    # pins collector v0.167.0 and runs go mod tidy
make test    # unit tests (no network: feeds are served by httptest)
make race
make bench
```

Replace the `github.com/taylor-williams-dynatrace/otelcol-security` module path with your repo, then add the component to your
distribution (see [`examples/builder-config.yaml`](examples/builder-config.yaml)). For a Bindplane/BDOT-based build,
register `threatintelprocessor.NewFactory()` in the distribution's processor factory list instead.

## Licensing — read before production use

abuse.ch data requires a (free) Auth-Key from https://auth.abuse.ch/. The Community API and exports are free under
abuse.ch's fair-use terms. abuse.ch states that use **"by companies, networks, or individuals with commercial or
for-profit needs may require a paid subscription"**, which is sold through Spamhaus as the "enhanced abuse.ch
commercial API". A customer deployment such as an RFP POC should run under a commercial subscription or under
the customer's own account and terms. Confirm with Legal. See https://abuse.ch/terms-of-use/.

## Known limitations / next steps

- **Cold start:** the indicator set lives in memory only. If the collector restarts, it re-downloads the feeds. A
  storage-extension-backed cache would help.
- **ThreatFox history:** the API returns at most the last 7 days. For a full bootstrap, add a provider for the
  ThreatFox full export (`…/v2/files/exports/{auth_key}/full.csv.zip`).
- **Every replica fetches independently**, so API load grows with the number of replicas. Run the processor on a
  small gateway tier, or add a shared cache, if you have many agents.
- **Memory:** loading the full MalwareBazaar dump (three hashes per sample) can take hundreds of MB. Size the
  collector and `memory_limiter` to match.
- **Logs only:** the matcher in `internal/` doesn't depend on the signal type, so trace and metric support could
  be added later.
- **Not yet verified against live abuse.ch:** the CSV column layouts in `internal/feeds/exports.go` come from
  abuse.ch's documented formats, and the parser reads column names from the export's `#` header line. Check them
  against a real download made with your key.
