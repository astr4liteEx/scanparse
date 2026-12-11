#!/usr/bin/env bash
# Exercise both Linux snapshot archives and the archive install without a tag
# or publication. Contents, checksum, --version and --describe must agree.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

scripts/release.sh --snapshot --output "$tmp/one" >/dev/null
(umask 077; scripts/release.sh --snapshot --output "$tmp/two" >/dev/null)
for name in SHA256SUMS scanparse_snapshot_linux_amd64.tar.gz \
	scanparse_snapshot_linux_arm64.tar.gz; do
	cmp "$tmp/one/$name" "$tmp/two/$name"
done
(cd "$tmp/one" && sha256sum -c SHA256SUMS >/dev/null)
for arch in amd64 arm64; do
	name="scanparse_snapshot_linux_$arch"
	tar -tzf "$tmp/one/$name.tar.gz" >"$tmp/contents"
	for entry in bin/scanparse bin/scanparse-filter bin/scanparse-scope \
		bin/scanparse-search bin/scanparse-services \
		schema/nessus-result.schema.json install.sh README.md LICENSE; do
		grep -Fx "$name/$entry" "$tmp/contents" >/dev/null
	done
	mkdir -p "$tmp/unpacked-$arch"
	tar -xzf "$tmp/one/$name.tar.gz" -C "$tmp/unpacked-$arch"
done

arch=$(go env GOARCH)
case $arch in amd64 | arm64) ;; *) echo "unsupported test architecture: $arch" >&2; exit 1 ;; esac
archive="$tmp/unpacked-$arch/scanparse_snapshot_linux_$arch"
sh "$archive/install.sh" --prefix "$tmp/prefix" >/dev/null
case $("$tmp/prefix/bin/scanparse" version --json) in
*'"version":"snapshot"'*) ;;
*) echo "archive version" >&2; exit 1 ;;
esac
case $("$tmp/prefix/bin/scanparse" --describe) in
*'"version":"snapshot"'*) ;;
*) echo "archive --describe version" >&2; exit 1 ;;
esac
case $("$tmp/prefix/bin/scanparse-filter" --describe) in
*'"version":"snapshot"'*) ;;
*) echo "stamped extension version" >&2; exit 1 ;;
esac
