package feeds

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// HTTPOptions are shared by all HTTP-based providers.
type HTTPOptions struct {
	Client    *http.Client
	UserAgent string
	// MaxBytes caps both the downloaded body and any decompressed zip entry.
	MaxBytes int64
}

// NewHTTPClient returns a client that is safe for credentialed feed
// requests: it follows at most 3 redirects, only to the same host and never
// from https to http, and strips Referer (which would carry a key that sits
// in the URL path). Go copies custom headers such as Auth-Key on redirect,
// so cross-host redirects are refused outright.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			orig := via[0].URL
			if req.URL.Host != orig.Host || (orig.Scheme == "https" && req.URL.Scheme != "https") {
				return errors.New("refusing cross-host or downgrade redirect")
			}
			req.Header.Del("Referer")
			return nil
		},
	}
}

// httpGetter performs conditional requests and remembers validators
// (ETag / Last-Modified) between calls. One instance per provider.
// Validators from a response only take effect after commit(), so a body
// that fails to parse is re-downloaded instead of being answered with 304
// forever.
type httpGetter struct {
	opts                HTTPOptions
	secret              string // redacted from every error message
	etag, lastModified  string
	pendingETag, pendLM string
}

func newHTTPGetter(opts HTTPOptions, secret string) *httpGetter {
	if opts.Client == nil {
		opts.Client = NewHTTPClient(60 * time.Second)
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 256 << 20
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "otelcol-threatintelprocessor"
	}
	return &httpGetter{opts: opts, secret: secret}
}

// redact removes the secret (raw and URL-escaped) from an error. The
// original error is deliberately not wrapped, because *url.Error embeds the
// full request URL, and abuse.ch export URLs carry the Auth-Key in the path.
func (g *httpGetter) redact(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if g.secret != "" {
		msg = strings.ReplaceAll(msg, g.secret, "REDACTED")
		msg = strings.ReplaceAll(msg, url.PathEscape(g.secret), "REDACTED")
		msg = strings.ReplaceAll(msg, url.QueryEscape(g.secret), "REDACTED")
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", msg, context.Canceled)
	}
	return errors.New(msg)
}

// do executes req. conditional enables If-None-Match / If-Modified-Since.
// It returns ErrNotModified on HTTP 304.
func (g *httpGetter) do(req *http.Request, conditional bool) ([]byte, error) {
	req.Header.Set("User-Agent", g.opts.UserAgent)
	if conditional {
		if g.etag != "" {
			req.Header.Set("If-None-Match", g.etag)
		}
		if g.lastModified != "" {
			req.Header.Set("If-Modified-Since", g.lastModified)
		}
	}
	resp, err := g.opts.Client.Do(req)
	if err != nil {
		return nil, g.redact(err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil, ErrNotModified
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("HTTP %d: credentials rejected (check the abuse.ch Auth-Key and its subscription/fair-use limits)", resp.StatusCode)
	case resp.StatusCode == http.StatusGone:
		return nil, fmt.Errorf("HTTP 410: endpoint retired; update the feed URL")
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("HTTP 429: rate limited; increase refresh_interval")
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, g.opts.MaxBytes+1))
	if err != nil {
		return nil, g.redact(fmt.Errorf("reading body: %w", err))
	}
	if int64(len(body)) > g.opts.MaxBytes {
		return nil, fmt.Errorf("response exceeds max_download_bytes (%d)", g.opts.MaxBytes)
	}
	if conditional {
		g.pendingETag = resp.Header.Get("ETag")
		g.pendLM = resp.Header.Get("Last-Modified")
	}
	if isZip(body) {
		return unzipFirst(body, g.opts.MaxBytes)
	}
	return body, nil
}

// commit makes the validators of the last successful response active.
// Call it only after the body has been parsed successfully.
func (g *httpGetter) commit() {
	g.etag, g.lastModified = g.pendingETag, g.pendLM
}

func isZip(b []byte) bool { return len(b) >= 4 && bytes.Equal(b[:4], []byte("PK\x03\x04")) }

// unzipFirst returns the first .csv/.json/.txt entry of a zip archive (the
// abuse.ch "full" dumps are single-file zips).
func unzipFirst(b []byte, maxBytes int64) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("opening zip: %w", err)
	}
	for _, f := range zr.File {
		switch strings.ToLower(path.Ext(f.Name)) {
		case ".csv", ".json", ".txt":
		default:
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("opening zip entry %q: %w", f.Name, err)
		}
		out, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("reading zip entry %q: %w", f.Name, err)
		}
		if int64(len(out)) > maxBytes {
			return nil, fmt.Errorf("zip entry %q exceeds max_download_bytes (%d)", f.Name, maxBytes)
		}
		return out, nil
	}
	return nil, errors.New("zip archive has no .csv/.json/.txt entry")
}

// expandAuthKey substitutes {auth_key} in an export URL template.
func expandAuthKey(tmpl, key string) string {
	return strings.ReplaceAll(tmpl, "{auth_key}", url.PathEscape(key))
}
