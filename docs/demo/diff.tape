Output docs/demo/diff.gif
Set Width 1440
Set Height 620
Source docs/demo/common.tape

Hide
Type "export PATH=/tmp/scanparse-demo/bin:/usr/bin:/bin; PS1='$ '; set -o pipefail; cd /tmp/scanparse-demo; clear"
Enter
Show

Type "scanparse diff --min-severity high last.nessus this.nessus"
Sleep 300ms
Enter
Sleep 4s
Type `scanparse diff last.nessus this.nessus | jq -c 'select(.diff.state != "present")' | scanparse table`
Sleep 300ms
Enter
Sleep 4.5s
Hide
