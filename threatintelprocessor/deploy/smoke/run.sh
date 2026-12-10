#!/usr/bin/env bash
# Builds a throwaway collector with the threatintel processor and runs it in
# the foreground against sample endpoint logs. Does not touch the installed
# BDOT collector or its service.
#
#   ./deploy/smoke/run.sh                                   # v0.166.0 / v1.72.0 (DBDOT v1.5.0)
#   OTEL_VERSION=v0.167.0 OTEL_STABLE_VERSION=v1.73.0 ./deploy/smoke/run.sh
set -euo pipefail

OTEL_VERSION="${OTEL_VERSION:-v0.166.0}"
OTEL_STABLE_VERSION="${OTEL_STABLE_VERSION:-v1.72.0}"
SMOKE_DIR="$(cd "$(dirname "$0")" && pwd)"
MODULE_DIR="$(cd "$SMOKE_DIR/../.." && pwd)"
export SMOKE_DIR

command -v go >/dev/null || { echo "Go is required (1.26+)"; exit 1; }

echo ">> Unit tests (module pinned to $OTEL_VERSION / $OTEL_STABLE_VERSION)"
(cd "$MODULE_DIR" && make deps COLLECTOR_VERSION="$OTEL_VERSION" COLLECTOR_STABLE_VERSION="$OTEL_STABLE_VERSION" && go test ./...)

echo ">> Installing OCB $OTEL_VERSION"
go install "go.opentelemetry.io/collector/cmd/builder@${OTEL_VERSION}"

echo ">> Building smoke collector"
sed -e "s#__OTEL_VERSION__#${OTEL_VERSION}#g" -e "s#__MODULE_DIR__#${MODULE_DIR}#g" \
  "$SMOKE_DIR/manifest.yaml.tmpl" > "$SMOKE_DIR/manifest.yaml"
(cd "$SMOKE_DIR" && "$(go env GOPATH)/bin/builder" --config manifest.yaml)

mkdir -p /tmp/threatintel-smoke
cp "$SMOKE_DIR/sample-endpoint.jsonl" /tmp/threatintel-smoke/endpoint.jsonl

echo ">> Running (Ctrl-C to stop). Expect 4 records tagged threat.detected=true, 1 untagged."
exec "$SMOKE_DIR/_build/otelcol-threatintel-smoke" --config "$SMOKE_DIR/config.yaml"
