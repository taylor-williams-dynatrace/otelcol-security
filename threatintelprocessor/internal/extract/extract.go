// Package extract pulls candidate observables (hashes, network endpoints,
// URLs) out of log records using config-driven field paths, so the processor
// works across endpoint log shapes: flat OTel/ECS attributes, nested JSON
// parsed into the body, Sysmon-style "Hashes" strings, and name/value arrays.
package extract

import (
	"regexp"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

// Kind is the category of a candidate value.
type Kind uint8

const (
	KindHash    Kind = iota + 1 // MD5/SHA1/SHA256 hex digest
	KindNetwork                 // IP, ip:port, hostname or host:port
	KindURL                     // full URL
)

// Candidate is one observable found in a record.
type Candidate struct {
	Kind  Kind
	Field string // configured path that produced it, or "body" for scans
	Value string
}

// Config selects where to look.
type Config struct {
	HashFields    []string
	NetworkFields []string
	URLFields     []string
	// ScanBody regex-scans string bodies for hashes, IPv4 addresses and URLs.
	// It catches unstructured logs at a CPU cost; prefer parsed fields.
	ScanBody bool
	// MaxDepth bounds nested and deep-key searches.
	MaxDepth int
}

type scope uint8

const (
	scopeAny scope = iota
	scopeAttributes
	scopeBody
	scopeBodyItself
)

type fieldPath struct {
	raw   string
	kind  Kind
	scope scope
	segs  []string
	join  [][]string // join[a][b] = strings.Join(segs[a:b], ".")
}

func compilePath(raw string, kind Kind) fieldPath {
	p := fieldPath{raw: raw, kind: kind}
	s := raw
	switch {
	case s == "body":
		p.scope = scopeBodyItself
		return p
	case strings.HasPrefix(s, "body."):
		p.scope, s = scopeBody, strings.TrimPrefix(s, "body.")
	case strings.HasPrefix(s, "attributes."):
		p.scope, s = scopeAttributes, strings.TrimPrefix(s, "attributes.")
	}
	p.segs = strings.Split(s, ".")
	n := len(p.segs)
	p.join = make([][]string, n+1)
	for a := 0; a <= n; a++ {
		p.join[a] = make([]string, n+1)
		for b := a + 1; b <= n; b++ {
			p.join[a][b] = strings.Join(p.segs[a:b], ".")
		}
	}
	return p
}

// MaxPaths is the maximum number of configured field paths.
const MaxPaths = maxPaths

const maxPaths = 256

// Extractor is safe for concurrent use; it holds only immutable state.
type Extractor struct {
	paths    []fieldPath
	bare     map[string][]int // single-segment key -> path indices
	scanBody bool
	maxDepth int
}

func New(cfg Config) *Extractor {
	e := &Extractor{scanBody: cfg.ScanBody, maxDepth: cfg.MaxDepth, bare: map[string][]int{}}
	if e.maxDepth <= 0 {
		e.maxDepth = 6
	}
	add := func(fields []string, k Kind) {
		for _, f := range fields {
			if len(e.paths) < maxPaths {
				e.paths = append(e.paths, compilePath(f, k))
			}
		}
	}
	add(cfg.HashFields, KindHash)
	add(cfg.NetworkFields, KindNetwork)
	add(cfg.URLFields, KindURL)
	for i, p := range e.paths {
		if p.scope != scopeBodyItself && len(p.segs) == 1 {
			e.bare[p.segs[0]] = append(e.bare[p.segs[0]], i)
		}
	}
	return e
}

// Extract appends candidates found in a record to out and returns it.
// Pass a reused slice (out[:0]) to avoid per-record allocations.
func (e *Extractor) Extract(attrs pcommon.Map, body pcommon.Value, out []Candidate) []Candidate {
	var bodyMap pcommon.Map
	hasBodyMap := body.Type() == pcommon.ValueTypeMap
	if hasBodyMap {
		bodyMap = body.Map()
	}

	var missing [maxPaths]bool
	anyMissing := false
	for i := range e.paths {
		p := &e.paths[i]
		found := false
		visit := func(v pcommon.Value) { found = true; out = emitValue(out, p.kind, p.raw, v) }

		switch p.scope {
		case scopeBodyItself:
			if body.Type() == pcommon.ValueTypeStr {
				out = emitValue(out, p.kind, p.raw, body)
			}
			continue
		case scopeAttributes:
			resolve(attrs, p, 0, 0, visit)
		case scopeBody:
			if hasBodyMap {
				resolve(bodyMap, p, 0, 0, visit)
			}
		case scopeAny:
			resolve(attrs, p, 0, 0, visit)
			if !found && hasBodyMap {
				resolve(bodyMap, p, 0, 0, visit)
			}
		}
		if !found && len(p.segs) == 1 {
			missing[i] = true
			anyMissing = true
		}
	}

	// Bare keys (e.g. "Hashes", "DestinationIp") not found at the top level
	// are searched for anywhere in nested attributes/body in ONE walk per
	// container. This covers event-log shapes such as
	// {"event_data": {"Hashes": "..."}} without exact paths.
	if anyMissing {
		onKey := func(inBody bool) func(string, pcommon.Value) {
			return func(key string, v pcommon.Value) {
				for _, i := range e.bare[key] {
					if !missing[i] {
						continue
					}
					p := &e.paths[i]
					if (inBody && p.scope == scopeAttributes) || (!inBody && p.scope == scopeBody) {
						continue
					}
					out = emitValue(out, p.kind, p.raw, v)
				}
			}
		}
		walk(attrs, e.maxDepth, onKey(false))
		if hasBodyMap {
			walk(bodyMap, e.maxDepth, onKey(true))
		}
	}

	if e.scanBody && body.Type() == pcommon.ValueTypeStr {
		out = scanString(out, body.Str())
	}
	return out
}

// resolve walks segs[from:] in m. Keys may be flat ("file.hash.sha256"),
// nested ({"file":{"hash":{"sha256":..}}}) or mixed; the longest key that
// exists at each level wins first, then shorter splits are tried.
func resolve(m pcommon.Map, p *fieldPath, from, depth int, visit func(pcommon.Value)) {
	n := len(p.segs)
	if depth > 8 || from >= n {
		return
	}
	for b := n; b > from; b-- {
		v, ok := m.Get(p.join[from][b])
		if !ok {
			continue
		}
		if b == n {
			visit(v)
			continue
		}
		switch v.Type() {
		case pcommon.ValueTypeMap:
			resolve(v.Map(), p, b, depth+1, visit)
		case pcommon.ValueTypeSlice:
			s := v.Slice()
			for i := 0; i < s.Len(); i++ {
				if el := s.At(i); el.Type() == pcommon.ValueTypeMap {
					resolve(el.Map(), p, b, depth+1, visit)
				}
			}
		}
	}
}

// walk calls fn for every key/value pair in m and its nested maps and
// slices of maps, up to depth levels. Name/value pair objects such as
// {"Name":"Hashes","#text":"SHA256=..."} are reported as fn("Hashes", value).
func walk(m pcommon.Map, depth int, fn func(string, pcommon.Value)) {
	if depth <= 0 {
		return
	}
	if name, v, ok := nameValuePair(m); ok {
		fn(name, v)
	}
	m.Range(func(k string, v pcommon.Value) bool {
		switch v.Type() {
		case pcommon.ValueTypeMap:
			walk(v.Map(), depth-1, fn)
		case pcommon.ValueTypeSlice:
			fn(k, v) // slices of strings, e.g. a list of IPs
			s := v.Slice()
			for i := 0; i < s.Len(); i++ {
				if el := s.At(i); el.Type() == pcommon.ValueTypeMap {
					walk(el.Map(), depth-1, fn)
				}
			}
		default:
			fn(k, v)
		}
		return true
	})
}

func nameValuePair(m pcommon.Map) (string, pcommon.Value, bool) {
	for _, nk := range [...]string{"name", "Name", "@Name"} {
		n, ok := m.Get(nk)
		if !ok || n.Type() != pcommon.ValueTypeStr {
			continue
		}
		for _, vk := range [...]string{"value", "Value", "#text"} {
			if v, ok := m.Get(vk); ok {
				return n.Str(), v, true
			}
		}
	}
	return "", pcommon.NewValueEmpty(), false
}

func emitValue(out []Candidate, kind Kind, field string, v pcommon.Value) []Candidate {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return emitString(out, kind, field, v.Str())
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		for i := 0; i < s.Len(); i++ {
			if el := s.At(i); el.Type() == pcommon.ValueTypeStr {
				out = emitString(out, kind, field, el.Str())
			}
		}
	}
	return out
}

func emitString(out []Candidate, kind Kind, field, s string) []Candidate {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return out
	}
	if kind != KindHash {
		return appendUnique(out, Candidate{Kind: kind, Field: field, Value: s})
	}
	// Plain digest, or a list such as Sysmon's
	// "SHA1=...,MD5=...,SHA256=...,IMPHASH=...".
	if !strings.ContainsAny(s, "=,;| ") {
		return appendUnique(out, Candidate{Kind: KindHash, Field: field, Value: s})
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '|' || r == ' ' }) {
		k, v, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			v = k
		} else if strings.EqualFold(strings.TrimSpace(k), "IMPHASH") {
			continue // import hashes are not file hashes
		}
		if v = strings.TrimSpace(v); isHexDigest(v) {
			out = appendUnique(out, Candidate{Kind: KindHash, Field: field, Value: v})
		}
	}
	return out
}

func isHexDigest(s string) bool {
	switch len(s) {
	case 32, 40, 64:
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func appendUnique(out []Candidate, c Candidate) []Candidate {
	for i := range out {
		if out[i].Kind == c.Kind && out[i].Value == c.Value {
			return out
		}
	}
	return append(out, c)
}

const (
	maxScanBytes      = 64 << 10
	maxScanCandidates = 32
)

var (
	hashRe = regexp.MustCompile(`\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b`)
	ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	urlRe  = regexp.MustCompile("\\bhttps?://[^\\s\"'<>`]+")
)

func scanString(out []Candidate, s string) []Candidate {
	if len(s) > maxScanBytes {
		s = s[:maxScanBytes]
	}
	for _, m := range hashRe.FindAllString(s, maxScanCandidates) {
		out = appendUnique(out, Candidate{Kind: KindHash, Field: "body", Value: m})
	}
	for _, m := range ipv4Re.FindAllString(s, maxScanCandidates) {
		out = appendUnique(out, Candidate{Kind: KindNetwork, Field: "body", Value: m})
	}
	for _, m := range urlRe.FindAllString(s, maxScanCandidates) {
		out = appendUnique(out, Candidate{Kind: KindURL, Field: "body", Value: strings.TrimRight(m, ".,;:)]}")})
	}
	return out
}
