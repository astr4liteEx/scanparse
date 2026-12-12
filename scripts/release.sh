#!/usr/bin/env bash
# Build the local release archives for HEAD:
# <output>/scanparse_<version>_linux_<arch>.tar.gz and SHA256SUMS. Each archive
# unpacks to one folder: bin/ (scanparse and the starter extensions, scanparse.jq
# inlined and the version stamped), schema/, docs/scanners.md (the scanner-pack
# and adapter contract README links to), install.sh (not executable, so gah
# doesn't install it), README.md and LICENSE.
#
# --snapshot builds without a tag and stamps the version "snapshot". Without it
# the tree must be clean, HEAD must be on a v* tag, and the tag must be v + the
# version in internal/app/app.go. Nothing is published. Archive bytes and modes
# do not depend on the caller's umask, clock or build machine.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
output="$root/dist"
snapshot=0
while (($#)); do
	case $1 in
	--snapshot) snapshot=1; shift ;;
	--output) [ $# -ge 2 ] || { echo "release.sh: --output needs a directory" >&2; exit 2; }; output=$2; shift 2 ;;
	*) echo "release.sh: unknown argument $1" >&2; exit 2 ;;
	esac
done
cd "$root"
umask 022
if [ "$snapshot" = 1 ]; then
	tag=snapshot
	version=snapshot
else
	if [ -n "$(git status --porcelain)" ]; then
		echo "release.sh: the working tree has changes; commit or stash them first" >&2
		exit 1
	fi
	tag=$(git describe --tags --exact-match --match 'v*' HEAD 2>/dev/null) || {
		echo "release.sh: HEAD is not on a v* tag" >&2
		exit 1
	}
	source=$(sed -n 's/^var version = "\(.*\)"$/\1/p' internal/app/app.go)
	if [ -z "$source" ] || [ "$tag" != "v$source" ]; then
		echo "release.sh: the tag $tag is not v + internal/app/app.go's version (${source:-missing})" >&2
		exit 1
	fi
	version=$source
fi
mkdir -p "$output"
output=$(cd "$output" && pwd -P)
names=()
for arch in amd64 arm64; do names+=("scanparse_${version}_linux_${arch}.tar.gz"); done
for name in "${names[@]}" SHA256SUMS; do
	if [ -e "$output/$name" ] || [ -L "$output/$name" ]; then
		echo "release.sh: output already exists: $output/$name" >&2
		exit 1
	fi
done
epoch=$(git log -1 --format=%ct HEAD)
work=$(mktemp -d "$output/.scanparse-release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
for arch in amd64 arm64; do
	name=scanparse_${version}_linux_${arch}
	dir="$work/$name"
	mkdir -p "$dir/bin" "$dir/schema" "$dir/docs"
	GOMAXPROCS=1 GOFLAGS=-p=1 CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
		go build -trimpath -buildvcs=false \
		-ldflags="-s -w -buildid= -X github.com/astr4liteEx/scanparse/internal/app.version=$version" \
		-o "$dir/bin/scanparse" ./cmd/scanparse
	for ext in extensions/scanparse-*; do
		scripts/stamp-extension.sh "$ext" "$version" >"$dir/bin/$(basename "$ext")"
		chmod 755 "$dir/bin/$(basename "$ext")"
	done
	install -m 644 schema/*.schema.json "$dir/schema/"
	install -m 644 docs/scanners.md "$dir/docs/"
	install -m 644 install.sh README.md LICENSE "$dir/"
	tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 \
		--numeric-owner --format=gnu -cf - "$name" | gzip -n -9 >"$work/$name.tar.gz"
done
(cd "$work" && sha256sum "${names[@]}" >SHA256SUMS)
for name in "${names[@]}" SHA256SUMS; do
	ln "$work/$name" "$output/$name" || { echo "release.sh: could not create $output/$name" >&2; exit 1; }
done
echo "release.sh: built $tag:"
ls -1 "$output"/scanparse_${version}_linux_*.tar.gz "$output/SHA256SUMS" | sed "s#$output/##"
