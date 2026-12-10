Output docs/demo/quick-start.gif
Set Width 1440
Set Height 640
Source docs/demo/common.tape

Hide
Type "export PATH=/tmp/scanparse-demo/bin:/usr/bin:/bin; PS1='$ '; set -o pipefail; cd /tmp/scanparse-demo; clear"
Enter
Show

Type "scanparse scan this.nessus"
Sleep 300ms
Enter
Sleep 3s
Type "scanparse items --min-severity medium this.nessus"
Sleep 300ms
Enter
Sleep 4.5s
Hide
