package threatintelprocessor

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/extract"
	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/feeds"
	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

const scopeName = "github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor"

// Attribute keys written on matching records. Names follow the Elastic
// Common Schema threat.* fieldset where one exists.
const (
	attrDetected      = "threat.detected"
	attrIndType       = "threat.indicator.type"
	attrIndValue      = "threat.indicator.value"
	attrIndProvider   = "threat.indicator.provider"
	attrIndConfidence = "threat.indicator.confidence"
	attrIndThreatType = "threat.indicator.threat_type"
	attrIndID         = "threat.indicator.id"
	attrIndReference  = "threat.indicator.reference"
	attrIndFirstSeen  = "threat.indicator.first_seen"
	attrIndTags       = "threat.indicator.tags"
	attrSoftwareName  = "threat.software.name"
	attrMatchedField  = "threat.matched.field"
	attrMatchedAtomic = "threat.matched.atomic"
	attrMatchedCount  = "threat.matched.count"
)

type threatIntelProcessor struct {
	cfg       *Config
	logger    *zap.Logger
	extractor *extract.Extractor
	allow     *ioc.Allowlist
	providers []feeds.Provider

	// store is replaced wholesale after each feed refresh; the hot path
	// only does an atomic load and map lookups.
	store atomic.Pointer[ioc.Store]

	mu   sync.Mutex
	sets map[string][]ioc.Indicator // last good set per provider

	cancel   context.CancelFunc
	wg       sync.WaitGroup
	initial  sync.WaitGroup
	minRetry time.Duration // first retry delay after a failed fetch

	candidates sync.Pool // *[]extract.Candidate

	meter      metric.Meter
	scanned    metric.Int64Counter
	matched    metric.Int64Counter
	feedErrors metric.Int64Counter
	gauge      metric.Int64ObservableGauge
	gaugeReg   metric.Registration
}

func newProcessor(cfg *Config, set processor.Settings) (*threatIntelProcessor, error) {
	allow, err := ioc.NewAllowlist(cfg.Allowlist.CIDRs, cfg.Allowlist.Domains, cfg.Allowlist.Hashes)
	if err != nil {
		return nil, err
	}
	network := append(append([]string{}, cfg.Fields.IPs...), cfg.Fields.Domains...)
	p := &threatIntelProcessor{
		cfg:    cfg,
		logger: set.Logger,
		allow:  allow,
		extractor: extract.New(extract.Config{
			HashFields:    cfg.Fields.Hashes,
			NetworkFields: network,
			URLFields:     cfg.Fields.URLs,
			ScanBody:      cfg.Fields.ScanBody,
		}),
		sets:     map[string][]ioc.Indicator{},
		minRetry: 30 * time.Second,
	}
	p.candidates.New = func() any { s := make([]extract.Candidate, 0, 16); return &s }
	p.store.Store(ioc.Empty())
	p.providers = buildProviders(cfg)

	meter := set.MeterProvider.Meter(scopeName)
	var errs [4]error
	p.scanned, errs[0] = meter.Int64Counter("otelcol.processor.threatintel.records.scanned",
		metric.WithDescription("Log records checked against threat intelligence"), metric.WithUnit("{record}"))
	p.matched, errs[1] = meter.Int64Counter("otelcol.processor.threatintel.records.matched",
		metric.WithDescription("Log records that matched an indicator"), metric.WithUnit("{record}"))
	p.feedErrors, errs[2] = meter.Int64Counter("otelcol.processor.threatintel.feed.errors",
		metric.WithDescription("Failed feed refreshes"), metric.WithUnit("{error}"))
	p.gauge, errs[3] = meter.Int64ObservableGauge("otelcol.processor.threatintel.indicators",
		metric.WithDescription("Indicators currently loaded"), metric.WithUnit("{indicator}"))
	if err := errors.Join(errs[:]...); err != nil {
		return nil, err
	}
	p.meter = meter
	return p, nil
}

func buildProviders(cfg *Config) []feeds.Provider {
	httpOpts := feeds.HTTPOptions{
		Client:    feeds.NewHTTPClient(cfg.HTTP.Timeout),
		UserAgent: cfg.HTTP.UserAgent,
		MaxBytes:  cfg.HTTP.MaxDownloadBytes,
	}
	var out []feeds.Provider
	pc := cfg.Providers
	if pc.ThreatFox.Enabled {
		out = append(out, feeds.NewThreatFox(feeds.ThreatFoxConfig{
			Endpoint:    pc.ThreatFox.Endpoint,
			AuthKey:     cfg.authKey(pc.ThreatFox.AuthKey),
			InitialDays: pc.ThreatFox.InitialDays,
			RefreshDays: pc.ThreatFox.RefreshDays,
			Interval:    pc.ThreatFox.RefreshInterval,
			Retention:   pc.ThreatFox.Retention,
			HTTP:        httpOpts,
		}))
	}
	if e := pc.URLhaus; e.Enabled {
		out = append(out, feeds.NewURLhaus(feeds.ExportConfig{
			URL: e.URL, AuthKey: cfg.authKey(e.AuthKey), Interval: e.RefreshInterval,
			Confidence: e.Confidence, OnlineOnly: e.OnlineOnly, HTTP: httpOpts,
		}))
	}
	if e := pc.MalwareBazaar; e.Enabled {
		out = append(out, feeds.NewMalwareBazaar(feeds.ExportConfig{
			URL: e.URL, AuthKey: cfg.authKey(e.AuthKey), Interval: e.RefreshInterval,
			Confidence: e.Confidence, HTTP: httpOpts,
		}))
	}
	for _, f := range pc.Files {
		out = append(out, feeds.NewFile(feeds.FileConfig{
			Name: f.Name, Path: f.Path, Interval: f.RefreshInterval, Confidence: f.Confidence,
		}))
	}
	return out
}

func (p *threatIntelProcessor) start(ctx context.Context, _ component.Host) error {
	reg, err := p.meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(p.gauge, int64(p.store.Load().Len()))
		return nil
	}, p.gauge)
	if err != nil {
		return err
	}
	p.gaugeReg = reg

	runCtx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.initial.Add(len(p.providers))
	for _, prov := range p.providers {
		p.wg.Add(1)
		go p.run(runCtx, prov)
	}
	if p.cfg.InitialLoadTimeout <= 0 {
		return nil
	}
	done := make(chan struct{})
	go func() { p.initial.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(p.cfg.InitialLoadTimeout):
		p.logger.Warn("Initial threat intel load timed out; continuing with partial indicators",
			zap.Duration("timeout", p.cfg.InitialLoadTimeout), zap.Int("indicators", p.store.Load().Len()))
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func (p *threatIntelProcessor) shutdown(ctx context.Context) error {
	if p.cancel != nil {
		p.cancel()
	}
	var errs []error
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}
	if p.gaugeReg != nil {
		errs = append(errs, p.gaugeReg.Unregister())
		p.gaugeReg = nil
	}
	return errors.Join(errs...)
}

func (p *threatIntelProcessor) run(ctx context.Context, prov feeds.Provider) {
	defer p.wg.Done()
	err := p.refresh(ctx, prov)
	p.initial.Done()
	backoff := p.minRetry
	for {
		iv := prov.Interval()
		var wait time.Duration
		if err != nil {
			// Failed: retry quickly (30s, 1m, 2m, ...) up to the normal interval,
			// so a flaky first load doesn't leave a feed empty for a full cycle.
			wait = min(backoff, iv)
			backoff = min(backoff*2, iv)
			p.logger.Info("Retrying threat intel feed", zap.String("provider", prov.Name()), zap.Duration("retry_in", wait))
		} else {
			backoff = p.minRetry
			// ±10% jitter so replicas don't hit abuse.ch in lockstep.
			wait = iv + time.Duration((rand.Float64()*0.2-0.1)*float64(iv))
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			err = p.refresh(ctx, prov)
		}
	}
}

// refresh fetches one provider and rebuilds the store. It returns an error
// only for failed fetches (not for "not modified").
func (p *threatIntelProcessor) refresh(ctx context.Context, prov feeds.Provider) error {
	start := time.Now()
	inds, err := prov.Fetch(ctx)
	switch {
	case errors.Is(err, feeds.ErrNotModified):
		p.logger.Debug("Threat intel feed unchanged", zap.String("provider", prov.Name()))
		return nil
	case err != nil:
		if ctx.Err() != nil {
			return nil
		}
		p.feedErrors.Add(ctx, 1, metric.WithAttributes(attribute.String("provider", prov.Name())))
		p.logger.Warn("Threat intel feed refresh failed; keeping last good data",
			zap.String("provider", prov.Name()), zap.Error(err))
		return err
	}

	p.mu.Lock()
	p.sets[prov.Name()] = inds
	st, skipped := p.rebuildLocked()
	p.mu.Unlock()

	fields := []zap.Field{
		zap.String("provider", prov.Name()),
		zap.Int("fetched", len(inds)),
		zap.Int("indicators_total", st.Len()),
		zap.Int("skipped", skipped),
		zap.Any("by_type", st.Counts()),
		zap.Duration("took", time.Since(start)),
	}
	// Export-based feeds report when abuse.ch generated the file, which
	// exposes upstream lag (observed 15-20 minutes) separately from ours.
	if g, ok := prov.(interface{ GeneratedAt() time.Time }); ok {
		if gen := g.GeneratedAt(); !gen.IsZero() {
			fields = append(fields, zap.Time("feed_generated_at", gen), zap.Duration("feed_age", time.Since(gen).Round(time.Second)))
		}
	}
	p.logger.Info("Threat intel feed refreshed", fields...)
	return nil
}

func (p *threatIntelProcessor) rebuildLocked() (*ioc.Store, int) {
	b := ioc.NewBuilder(p.allow)
	low := 0
	for _, set := range p.sets {
		for _, ind := range set {
			if ind.Confidence < p.cfg.MinConfidence {
				low++
				continue
			}
			b.Add(ind)
		}
	}
	skipped := b.Skipped + low
	st := b.Build()
	p.store.Store(st)
	return st, skipped
}

func (p *threatIntelProcessor) processLogs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	st := p.store.Load()
	if st.Len() == 0 {
		return ld, nil
	}
	bufp := p.candidates.Get().(*[]extract.Candidate)
	defer p.candidates.Put(bufp)

	var scanned int64
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				scanned++
				*bufp = p.extractor.Extract(lr.Attributes(), lr.Body(), (*bufp)[:0])
				m := p.match(st, *bufp)
				if m.ind == nil {
					continue
				}
				annotate(lr.Attributes(), m)
				p.matched.Add(ctx, 1, metric.WithAttributes(
					attribute.String("provider", m.ind.Provider),
					attribute.String("indicator_type", m.ind.ECSType()),
				))
			}
		}
	}
	p.scanned.Add(ctx, scanned)
	return ld, nil
}

type match struct {
	ind   *ioc.Indicator
	cand  extract.Candidate
	count int
}

func (p *threatIntelProcessor) match(st *ioc.Store, cands []extract.Candidate) match {
	var m match
	var seen [8]*ioc.Indicator // distinct indicators; one sample's 3 hashes count once
	nseen := 0
	consider := func(ind *ioc.Indicator, c extract.Candidate) {
		if ind == nil {
			return
		}
		dup := false
		for i := 0; i < nseen; i++ {
			if s := seen[i]; s == ind || (ind.ID != "" && s.ID == ind.ID && s.Provider == ind.Provider) {
				dup = true
				break
			}
		}
		if !dup {
			m.count++
			if nseen < len(seen) {
				seen[nseen] = ind
				nseen++
			}
		}
		if m.ind == nil || ind.Confidence > m.ind.Confidence {
			m.ind, m.cand = ind, c
		}
	}
	for _, c := range cands {
		switch c.Kind {
		case extract.KindHash:
			consider(st.LookupHash(c.Value), c)
		case extract.KindNetwork:
			consider(p.lookupNetwork(st, c.Value), c)
		case extract.KindURL:
			if ind := st.LookupURL(c.Value); ind != nil {
				consider(ind, c)
			} else if p.cfg.DeriveFromURLs {
				if host, ok := ioc.URLHost(c.Value); ok {
					consider(p.lookupNetwork(st, host), c)
				}
			}
		}
	}
	return m
}

// lookupNetwork classifies a value as ip:port, IP, host:port or hostname.
func (p *threatIntelProcessor) lookupNetwork(st *ioc.Store, v string) *ioc.Indicator {
	if ap, ok := ioc.ParseIPPort(v); ok {
		return st.LookupAddrPort(ap)
	}
	if a, ok := ioc.ParseIP(v); ok {
		return st.LookupAddr(a)
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
		if a, ok := ioc.ParseIP(v); ok {
			return st.LookupAddr(a)
		}
	}
	return st.LookupDomain(v, p.cfg.MatchSubdomains)
}

func annotate(attrs pcommon.Map, m match) {
	ind := m.ind
	attrs.PutBool(attrDetected, true)
	attrs.PutStr(attrIndType, ind.ECSType())
	attrs.PutStr(attrIndValue, ind.Value)
	attrs.PutStr(attrIndProvider, ind.Provider)
	attrs.PutInt(attrIndConfidence, int64(ind.Confidence))
	if ind.ThreatType != "" {
		attrs.PutStr(attrIndThreatType, ind.ThreatType)
	}
	if ind.Malware != "" {
		attrs.PutStr(attrSoftwareName, ind.Malware)
	}
	if ind.ID != "" {
		attrs.PutStr(attrIndID, ind.ID)
	}
	if ind.Reference != "" {
		attrs.PutStr(attrIndReference, ind.Reference)
	}
	if !ind.FirstSeen.IsZero() {
		attrs.PutStr(attrIndFirstSeen, ind.FirstSeen.UTC().Format(time.RFC3339))
	}
	if len(ind.Tags) > 0 {
		s := attrs.PutEmptySlice(attrIndTags)
		s.EnsureCapacity(len(ind.Tags))
		for _, t := range ind.Tags {
			s.AppendEmpty().SetStr(t)
		}
	}
	attrs.PutStr(attrMatchedField, m.cand.Field)
	attrs.PutStr(attrMatchedAtomic, m.cand.Value)
	attrs.PutInt(attrMatchedCount, int64(m.count))
}
