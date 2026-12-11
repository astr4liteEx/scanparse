# scanparse

scanparse reads Nessus and nmap scans and emits what is in them as records, for other tools to chain on. It knows nothing about the tools downstream.

## Scans

**Scan**:
One scanner's output: a Nessus `.nessus` file, or an nmap XML export. The scanner is detected from the XML root.
_Avoid_: report (that is report's), export

**Nmap scan**:
An nmap XML export, whose root is `nmaprun`. It is not a Nessus scan, and has no lossless `nessus-*` kinds.
_Avoid_: .nmap file (the extension varies), port scan

**NSE script**:
One nmap Scripting Engine check, a `<script>` in the XML. It becomes one shared observation, keyed by the script id. Nmap observations are inventory-only for now: the script id is not a downstream catalog key and no plugin ID is made from it.
_Avoid_: plugin (that is Nessus's), check (alone), plugin ID

**Scanner contract**:
The one internal descriptor for each scanner: XML roots, source/stream support, lossless kinds, shared emits, package support and whether its observations carry a downstream matching key. Routing and `--describe` metadata come from it.
_Avoid_: scanner registry, plugin registry

**Nessus plugin**:
One of Nessus's checks, identified by its Nessus plugin ID. Always written in full: the bare word "plugin" means a report plugin.
_Avoid_: plugin (alone), check, test

**Nessus plugin ID**:
A Nessus plugin's stable number, the key every tool downstream matches on. The plugin's name changes between feed versions; its ID doesn't.
_Avoid_: plugin name (as a key), check ID

**Result**:
One Nessus plugin's output for one host and port, a `ReportItem` in the scan. An nmap NSE script is the analogous input, but is called a script, not a Result.
_Avoid_: finding (that is report's), vuln, issue, report item

**Item**:
All of one Nessus plugin's results in a scan, grouped, with the hosts and endpoints it fired on.
_Avoid_: aggregate, finding, group

**Diff state**:
How a Result in a retest compares with the earlier scan: new, fixed, present, or host-missing when its Host was not in the retest at all, so an unscanned Host is never read as fixed.
_Avoid_: status, delta

**Host**:
One scanned machine, a `ReportHost` in a Nessus scan or a `<host>` in an nmap scan, known by its FQDN, IP or the name the scanner gave it. Both become the shared `host` kind.
_Avoid_: asset, target (that is report's), scope row

**Service**:
One Host, port and protocol where the scan reported something, whatever scanner or plug-in found it.
_Avoid_: port, endpoint (alone), listener

## scanparse

**Record kind**:
The name of a record's schema, carried in its `kind` member. scanparse's kinds are prefixed with the data they describe (`nessus-`), never with the tool's name.
_Avoid_: record type, scanparse-* (that names executables)

**Schema identity (`nessie`)**:
The historical `$id` namespace of scanparse's `nessus-*` schemas. It stays stable and keeps resolving; it is an alias, not a rename to match the project or its binary. Changing it needs evidence from each consumer that resolves the id, plus a migration.
_Avoid_: renaming it to `scanparse/` (not approved)

**Extension**:
An executable named `scanparse-<name>` that scanparse runs for `scanparse <name>` when it has no built-in verb of that name.
_Avoid_: plugin (that is report's), script, addon
