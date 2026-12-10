// Package feeds fetches and parses threat intelligence feeds into
// normalized ioc.Indicator values.
package feeds

import (
	"context"
	"errors"
	"time"

	"github.com/taylor-williams-dynatrace/otelcol-security/threatintelprocessor/internal/ioc"
)

// ErrNotModified is returned by Fetch when the upstream dataset has not
// changed since the previous successful fetch. Callers keep their last set.
var ErrNotModified = errors.New("feed not modified")

// Provider is one threat intelligence source.
type Provider interface {
	// Name is a stable identifier used in logs, metrics and attributes.
	Name() string
	// Interval is how often Fetch should be called.
	Interval() time.Duration
	// Fetch returns the provider's complete current indicator set (not a
	// delta), or ErrNotModified. Errors must never contain credentials.
	Fetch(ctx context.Context) ([]ioc.Indicator, error)
}
