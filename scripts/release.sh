#!/usr/bin/env bash
# release.sh builds the release archives for the tag at HEAD:
# dist/scanparse_<version>_linux_<arch>.tar.gz and dist/SHA256SUMS. Each archive
# unpacks to one folder: bin/ (scanparse and the starter extensions, scanparse.jq
# inlined and the version stamped), schema/, install.sh (not executable, so
# gah doesn't install it), README.md and LICENSE. It refuses to run on a
# dirty tree, off a v* tag, or when the tag isn't v + the version in
# internal/app/app.go. Go builds static binaries without cgo.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
	echo "release.sh: the working tree has changes; commit or stash them first" >&2
	exit 1
fi
tag=$(git describe --tags --exact-match --match 'v*' HEAD 2>/dev/null) || {
	echo "release.sh: HEAD is not on a v* tag" >&2
	exit 1
}
version=$(sed -n 's/^const version = "\(.*\)"$/\1/p' internal/app/app.go)
if [ -z "$version" ] || [ "$tag" != "v$version" ]; then
	echo "release.sh: the tag $tag is not v + internal/app/app.go's version (${version:-missing})" >&2
	exit 1
fi

rm -rf dist
mkdir -p dist
for arch in amd64 arm64; do
	name=scanparse_${version}_linux_${arch}
	dir=$(mktemp -d)
	mkdir -p "$dir/$name/bin" "$dir/$name/schema"
	GOMAXPROCS=1 GOFLAGS=-p=1 CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
		go build -trimpath -ldflags="-s -w" -o "$dir/$name/bin/scanparse" ./cmd/scanparse
	for ext in extensions/scanparse-*; do
		scripts/stamp-extension.sh "$ext" "$version" > "$dir/$name/bin/$(basename "$ext")"
		chmod 755 "$dir/$name/bin/$(basename "$ext")"
	done
	install -m 644 schema/*.schema.json "$dir/$name/schema/"
	install -m 644 install.sh README.md LICENSE "$dir/$name/"
	tar -C "$dir" --owner=0 --group=0 --numeric-owner --sort=name -czf "dist/$name.tar.gz" "$name"
	rm -rf "$dir"
done
(cd dist && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS)
echo "release.sh: built $tag:"
ls -1 dist
