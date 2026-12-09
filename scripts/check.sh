#!/bin/sh
# The gate every commit passes: format, lint and tests.
# With --perf, then the speed and memory check on a large synthetic scan
# (scripts/perf.py; a few minutes, and about 1 GB of temporary disk).
set -eu
cd "$(dirname "$0")/.."
echo "check: gofmt"
test -z "$(gofmt -l .)"
echo "check: go vet"
go vet ./...
echo "check: go test"
go test -count=1 ./...
if [ "${1:-}" = --perf ]; then
    python3 -I scripts/perf.py
fi
