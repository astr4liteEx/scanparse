#!/bin/sh
# The gate every commit passes: format, lint, tests, the shared chainkit
# conformance runner and the local archive/install test.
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
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "check: conformance"
runner=${CHAINKIT_CONFORMANCE:-../chainkit/conformance/conformance.py}
[ -f "$runner" ] || { echo "chainkit conformance runner not found; set CHAINKIT_CONFORMANCE" >&2; exit 2; }
go build -o "$tmp/scanparse" ./cmd/scanparse
python3 "$runner" "$tmp/scanparse" --spec "${runner%/*}/specs/scanparse.json" --allow-blocked
echo "check: packaging"
scripts/test-packaging.sh
if [ "${1:-}" = --perf ]; then
    python3 -I scripts/perf.py
fi
