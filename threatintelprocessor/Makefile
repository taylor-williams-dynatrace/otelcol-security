# Collector release to build against. Unstable modules use v0.x, stable
# modules (component, pdata, config/configopaque, ...) use the matching v1.x.
# DBDOT Contrib v1.5.0 (Bindplane) targets v0.166.0 / v1.72.0.
COLLECTOR_VERSION ?= v0.166.0
COLLECTOR_STABLE_VERSION ?= v1.72.0

.PHONY: deps fmt vet test race bench

# Resets requirements, then pins everything to one collector release so no
# newer module (e.g. a v1.73 pdata) leaks into a v0.166 build.
deps:
	awk '/^require/ {exit} {print}' go.mod > go.mod.tmp && mv go.mod.tmp go.mod
	rm -f go.sum
	go get go.opentelemetry.io/collector/processor/processorhelper@$(COLLECTOR_VERSION) \
	       go.opentelemetry.io/collector/processor/processortest@$(COLLECTOR_VERSION) \
	       go.opentelemetry.io/collector/config/configopaque@$(COLLECTOR_STABLE_VERSION)
	go mod tidy
	@grep -E 'collector/(component|pdata|processor|config/configopaque) ' go.mod

fmt:
	gofmt -s -w .

vet:
	go vet ./...

test:
	go test ./...

race:
	go test -race ./...

bench:
	go test -run '^$$' -bench . -benchmem ./...
