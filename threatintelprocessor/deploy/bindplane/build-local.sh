#!/usr/bin/env bash
# Compiles the full Bindplane (BYOC) manifest on this machine, using the
# local processor checkout instead of the repo-relative replace. Proves the
# version pins resolve and everything links BEFORE spending CI cycles.
# Expect 10-20 minutes on the first run (prometheus/hostmetrics are large).
set -euo pipefail

OTEL_VERSION="${OTEL_VERSION:-v0.166.0}"
HERE="$(cd "$(dirname "$0")" && pwd)"
MODULE_DIR="$(cd "$HERE/../.." && pwd)"
OUT="$HERE/_build-local"

go install "go.opentelemetry.io/collector/cmd/builder@${OTEL_VERSION}"

sed -e "s#=> \.\./threatintelprocessor#=> ${MODULE_DIR}#" \
    -e "s#output_path: \./_build#output_path: ${OUT}#" \
    "$HERE/manifest.yaml" > "$HERE/manifest.local.yaml"

time "$(go env GOPATH)/bin/builder" --config "$HERE/manifest.local.yaml"

BIN="$OUT/otelcol-security"
echo ">> Built: $BIN"
"$BIN" --version
echo ">> Components check (threatintel + Bindplane-required):"
"$BIN" components 2>/dev/null | grep -E 'threatintel|snapshot|throughputmeasurement|topology|opamp|routereceiver|route$' || true
