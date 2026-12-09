<div align="center">

# nessie

**Read Nessus and nmap scans and emit what is in them as JSON Lines records.**

[![CI](https://github.com/astr4liteEx/nessie/actions/workflows/ci.yml/badge.svg)](https://github.com/astr4liteEx/nessie/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg)
![Linux amd64 | arm64](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-lightgrey.svg)

[Features](#features) • [Install](#install) • [Quick start](#quick-start) • [Commands](#commands) • [Records](#records) • [Extensions](#extensions) • [Recipes](#recipes) • [Development](#development)

</div>

nessie turns a Nessus `.nessus` export or an nmap XML export into one JSON record per line, for jq and other tools to chain on. The scanner is detected from the XML root. Nessus keeps the scan's own values without loss; nmap is mapped to the same shared `host`, `service`, `component` and `observation` kinds. nessie doesn't correlate, tag or write findings: it is the converter in front of the tools that do.

![nessie scan summarising a scan, then nessie items listing its Nessus plugins from critical down, as tables](docs/demo/quick-start.gif)

## Features

- **Streaming:** a 400 MB scan converts in seconds at flat memory. The Policy section, often most of the file, is skipped without being read into memory.
- **Shared by default:** `results` emits scanner-neutral `observation` records for the rest of the chain. `--raw` keeps the lossless `nessus-result` stream, where every ReportItem element stays in `elements` and plugin output is opt-in with `--output`.
- **Chainable:** JSON Lines, `--describe` for every verb, and exit codes that tell problems from usage errors. It doubles as an [rpt](https://github.com/astr4liteEx/rpt) plugin.
- **Assets:** `assets` reads a Nessus scan's plugin output, or an nmap XML export, and emits shared `host`, `component` and `service` records, with a stable identity and order, for an inventory to import.
- **Nmap:** `results` and `assets` read nmap XML; NSE scripts become observations and open tcp/udp ports become services. `hosts` and `scan` stay Nessus-only because their lossless kinds are Nessus's.
- **Scan to scan:** `merge` de-duplicates scans of the same network, and `diff` marks each Result new, fixed, still present or on a Host that wasn't scanned.
- **Extensible:** any `nessie-<verb>` on `PATH` runs as `nessie <verb>`. The starters (`services`, `filter`, `search`, `scope`) are bash and jq.

## Install

nessie runs on Linux (amd64 and arm64). The binary is static and needs nothing else.

> [!NOTE]
> The starter extensions need bash and [jq](https://jqlang.org) 1.7 or newer. Without jq, the built-in commands still work.

### With gah

[gah](https://github.com/get-gah/gah) downloads the release archive, checks its digest and installs `nessie` and the starter extensions to `~/.local/bin` (add `--tag=<version>` for a specific release):

```sh
gah install astr4liteEx/nessie --unattended
ln -s nessie ~/.local/bin/rpt-nessus    # optional: run it as `rpt nessus`
```

### From a release

Download the archive for your machine and `SHA256SUMS` from the [releases](https://github.com/astr4liteEx/nessie/releases), then check, unpack and install:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf nessie_0.1.0_linux_amd64.tar.gz
sh nessie_0.1.0_linux_amd64/install.sh    # into ~/.local/bin; --prefix DIR, --rpt for rpt-nessus
```

`install.sh` only copies `bin/*`, so `cp nessie_0.1.0_linux_amd64/bin/* ~/.local/bin/` does the same. `schema/` holds the record schemas, for reference.

### With go install

Requires Go 1.27 or newer. This builds `nessie` only; the extensions are in [`extensions/`](extensions) and need `nessie.jq` beside them.

```sh
go install github.com/astr4liteEx/nessie/cmd/nessie@v0.1.0
```

## Quick start

```sh
nessie scan scan.nessus                      # what the scan is: names, versions, counts
nessie items --min-severity medium scan.nessus    # medium and above, one row per Nessus plugin
nessie results scan.nessus | jq -c 'select(.severity == "critical")' | nessie items
```

Each command writes JSON Lines to a pipe or file. On a terminal it draws
tables from the same lines instead; `--json` asks for records anyway.
`--plain` leaves the record world for another tool: one target per line,
such as `192.0.2.10:443`, with problems on stderr only. `nessie table` draws
records piped to it, and passes them on unchanged off a terminal.

> [!TIP]
> Most of a big scan is informational Results. `--min-severity low` drops them while reading, before anything else sees them.

## Commands

```
nessie <verb> [flags] [scan...]
```

| Verb | Reads | Emits |
| --- | --- | --- |
| `results` | Nessus or nmap scans | one `observation` per Result or NSE script (`nessus-result` with `--raw`, Nessus only): the base stream |
| `hosts` | Nessus scans | one `nessus-host` per ReportHost, every HostProperties tag and its Result counts |
| `scan` | Nessus scans | one `nessus-scan` per file: names, server preferences, counts, Nessus and feed versions |
| `assets` | Nessus or nmap scans | one `host`, then its `component` and `service` records: names, addresses, OS, hardware, software, ports; `--packages` adds Linux packages on Nessus only |
| `items` | scans or results | observations grouped by scanner and `check_id` (`nessus-item` with `--raw`) |
| `merge` | scans or results | observations de-duplicated across scans, the later scan winning (`nessus-result` with `--raw`) |
| `diff <old> <new>` | scans or results | each observation marked `new`, `present` (with what `changed`), `fixed` or `host-missing`; `--raw` marks lossless Results |
| `table` | records | the same records off a terminal, or tables on one |
| `help [verb]` | | the built-ins and the extensions on `PATH` |
| `version` | | nessie's version and its record schema versions |

Inputs are files, or stdin when none are named (`-` names it once). A scan and a JSON Lines stream are told apart by their first byte, and the scan's scanner by its XML root (`NessusClientData_v2` or `nmaprun`). `items`, `merge` and `diff` take either shape; a stream may mix `observation` and `nessus-result` records. `results` and `assets` read Nessus or nmap; `hosts` and `scan` read Nessus only. `--raw` is Nessus-only, because nmap has no lossless nessie kind. There is no decompression: pipe it in.

```sh
zcat scan.nessus.gz | nessie results
unzip -p export.zip scan.nessus | nessie scan
```

**Flags.** `--raw` reads and writes the lossless Nessus kinds instead of observations; it is refused on nmap scans. `--output` adds each Result's `plugin_output`, or an observation's or NSE script's `evidence`. `--min-severity` drops lower Results while reading; it takes `info`, `low`, `medium`, `high` or `critical`, or Nessus's numbers 0 to 4. nmap scripts carry no severity, so `--min-severity low` and above drops every nmap observation. `assets --packages` adds each Nessus host's distribution packages as software components; nmap has none. `--plain` prints each record's main target, a host or `host:port`, and sends problems to stderr only; it is for another tool, never for a pipe between these tools. `results`, `hosts`, `assets`, `items`, `merge` and `diff` take it (`items` only in shared mode). `--json` prints JSON Lines on a terminal. Every verb takes `--help` and `--describe`.

**Exit codes.** 0 when all went well; 1 when the input had problems, reported on stderr with file and line while nessie carries on with the next record or file; 2 for usage errors. Input errors also appear as error-level `problem` records after the good records. `diff` exits 0 whatever changed: test its output with `jq -e`.

### Nmap

`results` and `assets` also read nmap's XML export, detected by its `nmaprun` root. Their shared output is the same shape a Nessus scan produces:

```sh
nmap -sV -O -oX scan.xml 192.0.2.0/24
nessie assets scan.xml | jq -c 'select(.kind == "service")'
nessie results --output scan.xml | nessie items
```

- `assets` emits one `host` per up host, one OS `component` from the best `osmatch`, and one `service` per **open tcp/udp port**. Filtered, closed and sctp ports are not shared services; duplicate port/protocol entries keep the first description and add a warning problem.
- `results` emits one `observation` per NSE `script`, with `check_id` and `title` set to the script id. Host scripts have no port; a script inside a port keeps its port and protocol. Nmap assigns no severity, so observations have none.
- `scanner` is `nmap` on every record; `observed_at` is the host's end time, else its start, from nmap's epoch fields. Hosts, aliases, addresses and services are ordered by their identity, not by the order nmap wrote them.
- nmap's fixed `<!DOCTYPE nmaprun>` is accepted. Any other doctype, an internal subset, an entity declaration, malformed XML or a truncated scan is an error problem; hosts read before the break are still emitted.
- nmap has no lossless nessie kind, no scan summary and no package list, so `--raw`, `hosts`, `scan` and `assets --packages` do not apply to it.

### Comparing scans

`nessie diff` holds the older scan and streams the newer one against it. A Result only in the older scan is `fixed` if its Host was scanned again, and `host-missing` if it wasn't, so a Host left out of a retest never looks fixed.

![nessie diff between two monthly scans, then the same diff filtered with jq to what changed and drawn with nessie table](docs/demo/diff.gif)

### Chains

> [!IMPORTANT]
> Run chains with `set -o pipefail`. Without it, a nessie that failed halfway looks like an empty result.

```sh
set -o pipefail
nessie results --raw --output scan.nessus | jq -c 'select(.plugin_id == 22869)' > inventory.jsonl
```

For a large scan you'll query more than once, convert it once and work from the file: `nessie results --raw --output scan.nessus > scan.jsonl`.

## Records

Every record has `kind` and `schema_version`. The shared kinds are defined in chainkit's `schema/`; nessie's lossless kinds are in [`schema/`](schema). A `nessus-result` looks like this (trimmed):

```json
{"kind":"nessus-result","schema_version":1,
 "scan":{"file":"scan.nessus","name":"Weekly"},
 "host":{"name":"192.0.2.10","ip":"192.0.2.10","fqdn":"web.example.test"},
 "port":443,"protocol":"tcp","svc_name":"www","severity":2,
 "plugin_id":57582,"plugin_name":"SSL Self-Signed Certificate","plugin_family":"General",
 "elements":{"cvss3_base_score":["6.5"],"risk_factor":["Medium"],"synopsis":["..."]},
 "plugin_output":"..."}
```

- `severity` is Nessus's own number, 0 to 4: info, low, medium, high and critical. Tables show the names; records keep the number, so `jq 'select(.severity >= 3)'` means high and above.
- `elements` holds every child element of the ReportItem as a list of strings: repeated elements (`cve`, `bid`, `xref`) collect, and `cpe` and `see_also` split on newlines.
- `host.fqdn` and `host.ip` come from the `host-fqdn` and `host-ip` tags, when present.
- `assets` maps the scan onto chainkit's shared kinds: `hostname` is the fullest name (FQDN, then name, then properties), `ips` the scanned address, and every `component` and `service` links back by `hostname` and `ip`. Components keep the scanner's OS wording, hardware make and model, installed software and package lists; claims stay in the `results` observations. The same address scanned under several names is one host with aliases; a name at two addresses in one scan is an error; contradictory hardware, OS names or service names are kept as the first value with a warning problem.
- `merge` and `diff` match Hosts on fqdn, then ip, then name, and Results on Host, `plugin_id`, `port` and `protocol`.
- An Item whose line would pass 16 MiB (a big inventory plugin with `--output`) is split into parts, each with `part: {index, count}`; merge them by `plugin_id`. To avoid parts altogether, stay with `results --output`, where each line is one Result.

What nessie leaves out (the Policy's plugin preferences, attachments' attributes) is still in the XML, for `xmllint --xpath` or `xq`:

```sh
xmllint --xpath 'string(//ReportItem[@pluginID="19506"]/plugin_output)' scan.nessus
```

## Extensions

`nessie <verb>` runs a built-in if there is one, otherwise the first `nessie-<verb>` on `PATH`, with the same arguments, stdin and stdout, and `NESSIE_BIN` set to nessie's own path. `nessie help` lists them all. The protocol is [rpt's](https://github.com/astr4liteEx/rpt/blob/main/docs/plugin-protocol.md). On a terminal, an extension that describes its output as records has those records drawn as tables, as the built-ins' are.

The starters take scans (read through `nessie results`) or a results stream; `filter` matches observations by default, and the others use `--raw`:

| Extension | What it does |
| --- | --- |
| `nessie services` | one `nessus-service` per Host, port and protocol, with the plugins that fired there; `svc_name` from Service Detection when it ran; `--plain` prints `host:port` |
| `nessie filter` | keeps matching Results: `--plugin-id`, `--family`, `--host` (name, ip, fqdn or IPv4 CIDR), `--port`, `--protocol`, `--cve`, `--min-severity`, `--max-severity`, `--exploit-available`, `--where '<jq>'`. Comma lists match any; flags must all match |
| `nessie search` | keeps Results whose name, elements or output match a regex; `-i`, `--in cve,synopsis` |
| `nessie scope` | one rpt `scope` record per Host: `nessie scope scan.nessus \| rpt scope add` |

All four pass incoming `problem` records through unchanged. An upstream
problem does not itself change an extension's exit code.

![nessie services listing each Host's open ports, nessie filter picking two CVEs into nessie items, and a unique CVE list from jq](docs/demo/extensions.gif)

## Recipes

Web services for [nuclei](https://github.com/projectdiscovery/nuclei):

```sh
nessie services --plain scan.nessus | nuclei -l -
```

Every CVE in a scan, once:

```sh
nessie results --raw scan.nessus | jq -r '.elements.cve[]?' | sort -u
```

Hosts and their operating system:

```sh
nessie hosts scan.nessus \
  | jq -r '[.host.fqdn // .host.ip // .host.name, (.properties["operating-system"] // "" | split("\n")[0])] | @tsv'
```

Hosts on a subnet with a given OpenSSH flaw:

```sh
nessie filter --host 10.0.0.0/24 --cve CVE-2024-6387 scan.nessus | jq -r '.host.ip' | sort -u
```

What changed since the last scan, severity changes included:

```sh
nessie diff last.nessus this.nessus | jq -c 'select(.diff.state != "present" or (.diff.changed | length > 0))'
```

## Development

```sh
scripts/check.sh           # the gate, as CI runs it: gofmt, go vet and go test
scripts/check.sh --perf    # then speed and memory on a ~400 MB synthetic scan
go build ./cmd/nessie
NESSIE_RUST=path/to/nessie go test ./...  # also compare with the removed Rust reference live
```

Test scans in `testdata/scans` are hand-written, with documentation addresses and `example.test` names; `scripts/gen-scan.py` makes large synthetic ones. `scripts/release.sh` builds the release archives on a `v` tag, and pushing the tag publishes them.

The demo GIFs are recorded with [VHS](https://github.com/charmbracelet/vhs) against invented scans:

```sh
docs/demo/setup.sh && vhs docs/demo/quick-start.tape    # or extensions.tape, diff.tape
```
