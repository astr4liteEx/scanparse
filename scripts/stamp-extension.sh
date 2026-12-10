#!/usr/bin/env bash
# stamp-extension.sh <extension> <version>: prints the extension as it ships,
# with extensions/scanparse.jq inlined in place of its include and the version
# stamped in, so it is one self-contained file (gah installs executables
# flat, without scanparse.jq beside them). Fails if either marker is missing.
set -euo pipefail
src=$1
version=$2
lib="$(dirname "$0")/../extensions/scanparse.jq"
if grep -qx 'SCANPARSE_JQ' "$lib"; then
	echo "stamp-extension.sh: scanparse.jq holds the heredoc marker SCANPARSE_JQ on a line of its own" >&2
	exit 1
fi
out=$(awk -v ver="$version" -v lib="$lib" '
	/^VERSION=0\.0\.0-dev( |$)/ { print "VERSION=" ver; v++; next }
	/^LIB=.include "scanparse";.( |$)/ {
		print "LIB=$(cat <<'"'"'SCANPARSE_JQ'"'"'"
		while ((getline line < lib) > 0) print line
		print "SCANPARSE_JQ"
		print ")"
		l++
		next
	}
	{ print }
	END { if (v != 1 || l != 1) exit 3 }
' "$src") || {
	echo "stamp-extension.sh: $src lacks the VERSION=0.0.0-dev or LIB='include \"scanparse\";' line" >&2
	exit 1
}
printf '%s\n' "$out"
