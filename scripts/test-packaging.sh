#!/usr/bin/env bash
# Exercise both Linux snapshot archives and the archive install without a tag
# or publication. Contents, checksum, --version, --describe and the installed
# built-in and pack surface must agree, and no archive may carry a leading v.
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
	case $name in scanparse_v*) echo "archive name has a leading v" >&2; exit 1 ;; esac
	tar -tzf "$tmp/one/$name.tar.gz" >"$tmp/contents"
	for entry in bin/scanparse bin/scanparse-filter bin/scanparse-scope \
		bin/scanparse-search bin/scanparse-services \
		schema/nessus-result.schema.json docs/scanners.md install.sh README.md LICENSE; do
		grep -Fx "$name/$entry" "$tmp/contents" >/dev/null
	done
	mkdir -p "$tmp/unpacked-$arch"
	tar -xzf "$tmp/one/$name.tar.gz" -C "$tmp/unpacked-$arch"
	# install.sh must stay non-executable so an installer does not run it by accident.
	[ "$(stat -c %a "$tmp/unpacked-$arch/$name/install.sh")" = 644 ]
done

arch=$(go env GOARCH)
case $arch in amd64 | arm64) ;; *) echo "unsupported test architecture: $arch" >&2; exit 1 ;; esac
archive="$tmp/unpacked-$arch/scanparse_snapshot_linux_$arch"
sh "$archive/install.sh" --prefix "$tmp/prefix" >/dev/null
sh "$archive/install.sh" --bin-dir "$tmp/bin" >/dev/null
for bindir in prefix/bin bin; do
	bin="$tmp/$bindir/scanparse"
	case $("$bin" version --json) in
	*'"version":"snapshot"'*) ;;
	*) echo "archive version from $bindir" >&2; exit 1 ;;
	esac
	case $("$bin" --describe) in
	*'"version":"snapshot"'*) ;;
	*) echo "archive --describe version from $bindir" >&2; exit 1 ;;
	esac
done
case $("$tmp/prefix/bin/scanparse-filter" --describe) in
*'"version":"snapshot"'*) ;;
*) echo "stamped extension version" >&2; exit 1 ;;
esac
# The extensible surface ships in the installed binary: both built-ins are
# listed and a hand-written fixture parses without a pack install.
case $("$tmp/bin/scanparse" scanners list --json) in
*'"id":"nessus"'*'"id":"nmap"'*) ;;
*) echo "installed scanners list is missing a built-in" >&2; exit 1 ;;
esac
"$tmp/bin/scanparse" results testdata/scans/compliance.nessus >"$tmp/nessus.jsonl"
head -n 1 "$tmp/nessus.jsonl" | grep -F '"kind":"observation"' >/dev/null
head -n 1 "$tmp/nessus.jsonl" | grep -F '"scanner":"nessus"' >/dev/null
"$tmp/bin/scanparse" results testdata/scans/nmap-basic.xml >"$tmp/nmap.jsonl"
head -n 1 "$tmp/nmap.jsonl" | grep -F '"kind":"observation"' >/dev/null
head -n 1 "$tmp/nmap.jsonl" | grep -F '"scanner":"nmap"' >/dev/null
# The proof pack validates, installs opt-in and reads its fixture from the
# installed binary. State stays under the test temporary directory.
export XDG_STATE_HOME="$tmp/state"
"$tmp/bin/scanparse" scanners validate testdata/scanners/acme/pack.yaml
"$tmp/bin/scanparse" scanners install testdata/scanners/acme/pack.yaml --trust local --enable >/dev/null
case $("$tmp/bin/scanparse" results testdata/scanners/acme/fixtures/basic.xml) in
*'"scanner":"acme"'*) ;;
*) echo "installed proof pack did not parse its fixture" >&2; exit 1 ;;
esac
"$tmp/bin/scanparse" scanners remove acme
