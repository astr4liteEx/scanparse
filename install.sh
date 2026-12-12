# install.sh [--prefix DIR | --bin-dir DIR] [--report]: installs scanparse and
# its starter extensions from this release folder. Run it with sh or bash:
# sh install.sh
#
#   --prefix DIR   install into DIR/bin (default: ~/.local, so ~/.local/bin)
#   --bin-dir DIR  install directly into DIR (no /bin appended)
#   --report       also link report-nessus to scanparse, so report runs it as a plugin
set -eu

prefix=${HOME:?}/.local
bindir=
report=0
while [ $# -gt 0 ]; do
	case $1 in
	--prefix) [ $# -ge 2 ] || { echo "install.sh: --prefix needs a folder" >&2; exit 2; }; prefix=$2; bindir=; shift 2 ;;
	--prefix=*) prefix=${1#*=}; bindir=; shift ;;
	--bin-dir) [ $# -ge 2 ] || { echo "install.sh: --bin-dir needs a folder" >&2; exit 2; }; bindir=$2; shift 2 ;;
	--bin-dir=*) bindir=${1#*=}; shift ;;
	--report) report=1; shift ;;
	-h | --help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
	*) echo "install.sh: unknown argument $1 (see sh install.sh --help)" >&2; exit 2 ;;
	esac
done
[ -n "$bindir" ] || bindir=$prefix/bin

here=$(cd "$(dirname "$0")" && pwd)
[ -x "$here/bin/scanparse" ] || { echo "install.sh: run it from the unpacked release folder (no bin/scanparse beside it)" >&2; exit 1; }
mkdir -p "$bindir"
for f in "$here"/bin/*; do
	cp "$f" "$bindir/"
	chmod 755 "$bindir/$(basename "$f")"
	echo "installed $bindir/$(basename "$f")"
done
if [ "$report" = 1 ]; then
	ln -sf scanparse "$bindir/report-nessus"
	echo "linked $bindir/report-nessus -> scanparse"
fi
case ":$PATH:" in
*":$bindir:"*) ;;
*) echo "note: $bindir is not on PATH; add it to run scanparse by name" ;;
esac
command -v jq >/dev/null 2>&1 || echo "note: the starter extensions need jq 1.7 or later, and there is no jq on PATH"
