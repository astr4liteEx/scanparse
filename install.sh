# install.sh [--prefix DIR] [--report]: installs scanparse and its starter
# extensions from this release folder. Run it with sh: sh install.sh
#
#   --prefix DIR   install into DIR/bin (default: ~/.local, so ~/.local/bin)
#   --report          also link report-nessus to scanparse, so report runs it as a plugin
set -eu

prefix=${HOME:?}/.local
report=0
while [ $# -gt 0 ]; do
	case $1 in
	--prefix) [ $# -ge 2 ] || { echo "install.sh: --prefix needs a folder" >&2; exit 2; }; prefix=$2; shift 2 ;;
	--prefix=*) prefix=${1#*=}; shift ;;
	--report) report=1; shift ;;
	-h | --help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "install.sh: unknown argument $1 (see sh install.sh --help)" >&2; exit 2 ;;
	esac
done

here=$(cd "$(dirname "$0")" && pwd)
[ -x "$here/bin/scanparse" ] || { echo "install.sh: run it from the unpacked release folder (no bin/scanparse beside it)" >&2; exit 1; }
mkdir -p "$prefix/bin"
for f in "$here"/bin/*; do
	cp "$f" "$prefix/bin/"
	chmod 755 "$prefix/bin/$(basename "$f")"
	echo "installed $prefix/bin/$(basename "$f")"
done
if [ "$report" = 1 ]; then
	ln -sf scanparse "$prefix/bin/report-nessus"
	echo "linked $prefix/bin/report-nessus -> scanparse"
fi
case ":$PATH:" in
*":$prefix/bin:"*) ;;
*) echo "note: $prefix/bin is not on PATH; add it to run scanparse by name" ;;
esac
command -v jq >/dev/null 2>&1 || echo "note: the starter extensions need jq 1.7 or later, and there is no jq on PATH"
