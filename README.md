<div align="center">

# scanparse

**Read Nessus and nmap scans and emit what is in them as JSON Lines records.**

[![CI](https://github.com/astr4liteEx/scanparse/actions/workflows/ci.yml/badge.svg)](https://github.com/astr4liteEx/scanparse/actions/workflows/ci.yml)
![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)
![Linux amd64/arm64](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-lightgrey)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

[Overview](#overview) • [Install](#install) • [Quick start](#quick-start) • [Commands](#commands) • [Records](#records) • [Extensions](#extensions) • [Settings](#settings) • [Exit codes](#exit-codes) • [Recipes](#recipes) • [Development](#development) • [License](#license)

</div>

## Overview

scanparse turns a Nessus `.nessus` export, an nmap XML export or an installed scanner pack into one JSON record per line, for jq and other tools to chain on. The scanner is detected from the content, or pinned with `--scanner <id>`. Nessus keeps the scan's own values without loss; nmap and third-party packs are mapped to the same shared `host`, `service`, `component` and `observation` kinds. scanparse doesn't correlate, tag or write findings: it is the converter in front of the tools that do.

- **Streaming:** a 400 MB scan converts in seconds at flat memory. The Policy section, often most of the file, is skipped without being read into memory, and an opt-out `plugin_output` is consumed without building its text.
- **Shared by default:** `results` emits scanner-neutral `observation` records for the rest of the chain. `--raw` keeps the lossless `nessus-result` stream, where every ReportItem element stays in `elements` and plugin output is opt-in with `--output`.
- **Chainable:** JSON Lines, `--describe` for every verb, and exit codes that tell problems from usage errors. It doubles as a [report](https://github.com/astr4liteEx/report) plugin.
- **Assets:** `assets` reads a Nessus scan's plugin output, or an nmap XML export, and emits shared `host`, `component` and `service` records, with a stable identity and order, for an inventory to import.
- **Scan to scan:** `merge` de-duplicates scans of the same network, and `diff` marks each Result new, fixed, still present or on a Host that wasn't scanned.
- **Extensible:** declarative scanner packs and trusted executable adapters add formats beyond Nessus and nmap, all emitting the same shared records. Any `scanparse-<verb>` on `PATH` still runs as `scanparse <verb>`; the starters (`services`, `filter`, `search`, `scope`) are bash and jq.

## Install

This release is `v0.2.0`. **From a release archive:** download `scanparse_0.2.0_linux_amd64.tar.gz` (or `scanparse_0.2.0_linux_arm64.tar.gz`) and `SHA256SUMS`, check the checksum, extract the archive and run its installer:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar xzf scanparse_0.2.0_linux_amd64.tar.gz
sh scanparse_0.2.0_linux_amd64/install.sh --bin-dir "$HOME/.local/bin"
```

`install.sh` copies `bin/*`; `--bin-dir DIR` installs straight into `DIR`, `--prefix DIR` installs into `DIR/bin` (the default is `~/.local/bin`), and `--report` also links `report-nessus`. Run it with `sh` or `bash`. `schema/` holds the record schemas and `docs/scanners.md` the scanner-pack and adapter contract, both for reference.

**From a checkout** (Go 1.27 or newer): build the binary from a clone; the starter extensions are in [`extensions/`](extensions) and need `scanparse.jq` beside them:

```sh
go build -o ./bin/scanparse ./cmd/scanparse
```

For a local release archive, run `scripts/release.sh --snapshot`. It builds the same Linux archives as a tagged release, with reproducible bytes, `SHA256SUMS` and an `install.sh` that installs into a temporary prefix.

Part of the [suite](https://github.com/astr4liteEx/suite); once the first release is published, install it with `suite install scanparse`.

> [!NOTE]
> The starter extensions need bash and [jq](https://jqlang.org) 1.7 or newer. Without jq, the built-in commands still work.

> [!IMPORTANT]
> scanparse is developed and tested on Linux, and releases are Linux only.

## Quick start

```sh
scanparse scan scan.nessus                      # what the scan is: names, versions, counts
scanparse items --min-severity medium scan.nessus    # medium and above, one row per Nessus plugin
scanparse results scan.nessus | jq -c 'select(.severity == "critical")' | scanparse items
```

![scanparse scan summarising a scan, then scanparse items listing its Nessus plugins from critical down, as tables](docs/demo/quick-start.gif)

Each command writes JSON Lines to a pipe or file. On a terminal it draws tables from the same lines instead; `--json` asks for records anyway. `--plain` leaves the record world for another tool: one target per line, such as `192.0.2.10:443`, with problems on stderr only. `scanparse table` draws records piped to it, and passes them on unchanged off a terminal.

> [!TIP]
> Most of a big scan is informational Results. `--min-severity low` drops them while reading, before anything else sees them.

## Commands

```
scanparse <verb> [flags] [scan...]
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
| `scanners` | | `list`, `describe`, `validate`, `install`, `enable` and `remove` scanner packs |
| `table` | records | the same records off a terminal, or tables on one |
| `help [verb]` | | the built-ins and the extensions on `PATH` |
| `version` | | scanparse's version and its record schema versions |

Inputs are files, or stdin when none are named (`-` names it once). A scan and a JSON Lines stream are told apart by their first byte. Built-in scans are detected by their XML root (`NessusClientData_v2` or `nmaprun`); enabled packs are detected from a magic prefix, XML root, JSON pointer or key, or CSV header. `--scanner <id>` skips detection and names a built-in or enabled pack, and is the escape when zero or several packs match. `items`, `merge` and `diff` take either shape; a stream may mix `observation` and `nessus-result` records. `results` and `assets` read Nessus, nmap or packs; `hosts` and `scan` read Nessus only. `--raw` is Nessus-only, because nmap and packs have no lossless scanparse kind. There is no decompression: pipe it in.

```sh
zcat scan.nessus.gz | scanparse results
unzip -p export.zip scan.nessus | scanparse scan
```

**Flags.** `--scanner <id>` forces a built-in or enabled pack and skips detection; an unknown, disabled or untrusted id is a usage error. `--raw` reads and writes the lossless Nessus kinds instead of observations; it is refused on nmap and pack scans. `--output` adds each Result's `plugin_output`, or an observation's or NSE script's `evidence`. `--min-severity` drops lower Results while reading; it takes `info`, `low`, `medium`, `high` or `critical`, or Nessus's numbers 0 to 4. nmap scripts carry no severity, so `--min-severity low` and above drops every nmap observation. `assets --packages` adds each Nessus host's distribution packages as software components; nmap has none. `--plain` prints each record's main target, a host or `host:port`, and sends problems to stderr only; it is for another tool, never for a pipe between these tools. `results`, `hosts`, `assets`, `items`, `merge` and `diff` take it (`items` only in shared mode). `--json` prints JSON Lines on a terminal. Every verb takes `--help` and `--describe`.

### Nmap

`results` and `assets` also read nmap's XML export, detected by its `nmaprun` root. Their shared output is the same shape a Nessus scan produces:

```sh
nmap -sV -O -oX scan.xml 192.0.2.0/24
scanparse assets scan.xml | jq -c 'select(.kind == "service")'
scanparse results --output scan.xml | scanparse items
```

- `assets` emits one `host` per up host, one OS `component` from the best `osmatch`, and one `service` per **open tcp/udp port**. Filtered, closed and sctp ports are not shared services; duplicate port/protocol entries keep the first description and add a warning problem.
- `results` emits one `observation` per NSE `script`, with `check_id` and `title` set to the script id. Host scripts have no port; a script inside a port keeps its port and protocol. Nmap assigns no severity, so observations have none.
- `scanner` is `nmap` on every record; `observed_at` is the host's end time, else its start, from nmap's epoch fields. Hosts, aliases, addresses and services are ordered by their identity, not by the order nmap wrote them.
- nmap's fixed `<!DOCTYPE nmaprun>` is accepted. Any other doctype, an internal subset, an entity declaration, malformed XML or a truncated scan is an error problem; hosts read before the break are still emitted.
- nmap has no lossless scanparse kind, no scan summary and no package list, so `--raw`, `hosts`, `scan` and `assets --packages` do not apply to it.
- nmap observations are **inventory-only** for now: `check_id` is the NSE script id, which is not a downstream catalog key. No plugin ID is synthesized from it, and a matching tool that does not know the `nmap` scanner skips them. A real nmap key definition is a separate product decision (U13).

### Scanner contract

One registry of scanner implementations is the only routing table. Each scanner carries its XML roots, whether `results`/`items`/`merge`/`diff` and `assets` read it, its lossless kinds, the shared kinds it emits, whether `assets --packages` applies, and whether its observations carry a downstream matching key. The source and stream commands look a scanner up from the registry, and their `--describe` answers take the real input, `reads` and `emits` from that contract. The registry is built at startup from the embedded Nessus and nmap packs, in a fixed order. An XML root that is neither Nessus nor nmap gets one clear error.

Nessus and nmap stay built in; declarative scanner packs and trusted executable adapters add other formats, all emitting the shared records. Detection never silently picks: zero matches is an input error and several matches list every candidate and require `--scanner`. The scanner-pack schema version 1, adapter protocol version 1, detection order, trust tiers, `scanners` commands and migration notes are specified in [docs/scanners.md](docs/scanners.md).

```sh
scanparse scanners list
scanparse scanners validate ./acme/pack.yaml
scanparse scanners install ./acme/pack.yaml --trust local --enable
scanparse results --scanner acme acme-export.xml
scanparse scanners remove acme
```

Installed packs start `unknown` and disabled. `--trust` and `--enable` are two
explicit local decisions. An adapter pack runs a trusted program on `PATH`; it
is bounded in time, output and environment but is not sandboxed.

**Upgrading from v0.1.0.** There is nothing to migrate: v0.1.0 kept no scanner
state, and `install.sh` replaces the binaries and starter extensions in place.
The first `scanners install` creates
`${XDG_STATE_HOME:-$HOME/.local/state}/scanparse/scanners/`. Existing commands,
records and exit codes are unchanged; `--raw`, `hosts`, `scan` and
`assets --packages` keep their v0.1.0 Nessus-only, lossless meaning.

### Comparing scans

`scanparse diff` holds the older scan and streams the newer one against it. A Result only in the older scan is `fixed` if its Host was scanned again, and `host-missing` if it wasn't, so a Host left out of a retest never looks fixed.

![scanparse diff between two monthly scans, then the same diff filtered with jq to what changed and drawn with scanparse table](docs/demo/diff.gif)

### Chains

> [!IMPORTANT]
> Run chains with `set -o pipefail`. Without it, a scanparse that failed halfway looks like an empty result.

```sh
set -o pipefail
scanparse results --raw --output scan.nessus | jq -c 'select(.plugin_id == 22869)' > inventory.jsonl
```

For a large scan you'll query more than once, convert it once and work from the file: `scanparse results --raw --output scan.nessus > scan.jsonl`.

## Records

Every record has `kind` and `schema_version`. The shared kinds are defined in chainkit's `schema/`; scanparse's lossless kinds are in [`schema/`](schema). The `nessus-*` schema files keep their historical `nessie` `$id`, a stable alias rather than a rename to match the project; the kinds are scanparse's lossless Nessus records. Any identity change needs evidence from every consumer that resolves the `$id` (S26/U2). scanparse sets no `format`: only report sets it. A `nessus-result` looks like this (trimmed):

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
- An Item whose line would pass 16 MiB (a big inventory plugin with `--output`) is split into parts, each with `part: {index, count}`; merge them by `plugin_id`. To avoid parts altogether, stay with `results --output`, where each line is one Result. `--output` keeps the whole field, so its size is bounded by what you asked to keep; without `--output`, `plugin_output` is skipped without being built.

What scanparse leaves out (the Policy's plugin preferences, attachments' attributes) is still in the XML, for `xmllint --xpath` or `xq`:

```sh
xmllint --xpath 'string(//ReportItem[@pluginID="19506"]/plugin_output)' scan.nessus
```

## Extensions

`scanparse <verb>` runs a built-in if there is one, otherwise the first `scanparse-<verb>` on `PATH`, with the same arguments, stdin and stdout, and `SCANPARSE_BIN` set to scanparse's own path. `scanparse help` lists them all. The protocol is [report's](https://github.com/astr4liteEx/report/blob/main/docs/plugin-protocol.md). On a terminal, an extension that describes its output as records has those records drawn as tables, as the built-ins' are.

The starters take scans (read through `scanparse results`) or a results stream; `filter` matches observations by default, and the others use `--raw`:

| Extension | What it does |
| --- | --- |
| `scanparse services` | one `nessus-service` per Host, port and protocol, with the plugins that fired there; `svc_name` from Service Detection when it ran; `--plain` prints `host:port` |
| `scanparse filter` | keeps matching Results: `--plugin-id`, `--family`, `--host` (name, ip, fqdn or IPv4 CIDR), `--port`, `--protocol`, `--cve`, `--min-severity`, `--max-severity`, `--exploit-available`, `--where '<jq>'`. Comma lists match any; flags must all match |
| `scanparse search` | keeps Results whose name, elements or output match a regex; `-i`, `--in cve,synopsis` |
| `scanparse scope` | one report `scope` record per Host: `scanparse scope scan.nessus \| report scope add` |

All four pass incoming `problem` records through unchanged. An upstream
problem does not itself change an extension's exit code.

![scanparse services listing each Host's open ports, scanparse filter picking two CVEs into scanparse items, and a unique CVE list from jq](docs/demo/extensions.gif)

## Settings

scanparse reads no settings file. Behaviour comes from the command flags, the
scanner registry and two environment variables: `XDG_STATE_HOME` moves the
registry (the default is `~/.local/state/scanparse/scanners/`), and
`SCANPARSE_BIN` names the binary for an extension. Install and trust decisions
are stored per pack with `scanparse scanners`:

```sh
scanparse scanners install ./acme/pack.yaml --trust local --enable
scanparse scanners list
```

## Exit codes

- `0`: every input was read and every record written.
- `1`: an input had problems. They are reported on stderr with file and line, and scanparse carries on with the next record or file. Input errors also appear as error-level `problem` records after the good records.
- `2`: usage error.
- `3`: scanparse could not do the work, such as a scanner registry or write failure.

`diff` exits 0 whatever changed: test its output with `jq -e`.

## Recipes

Web services for [nuclei](https://github.com/projectdiscovery/nuclei):

```sh
scanparse services --plain scan.nessus | nuclei -l -
```

Every CVE in a scan, once:

```sh
scanparse results --raw scan.nessus | jq -r '.elements.cve[]?' | sort -u
```

Hosts and their operating system:

```sh
scanparse hosts scan.nessus \
  | jq -r '[.host.fqdn // .host.ip // .host.name, (.properties["operating-system"] // "" | split("\n")[0])] | @tsv'
```

Hosts on a subnet with a given OpenSSH flaw:

```sh
scanparse filter --host 10.0.0.0/24 --cve CVE-2024-6387 scan.nessus | jq -r '.host.ip' | sort -u
```

What changed since the last scan, severity changes included:

```sh
scanparse diff last.nessus this.nessus | jq -c 'select(.diff.state != "present" or (.diff.changed | length > 0))'
```

## Development

```sh
scripts/check.sh           # the gate: gofmt, go vet, go test, conformance and local archives
scripts/check.sh --perf    # then speed and memory on a ~400 MB synthetic scan
go build ./cmd/scanparse
SCANPARSE_RUST=path/to/scanparse go test ./...  # also compare with the removed Rust reference live
```

Test scans in `testdata/scans` are hand-written, with documentation addresses and `example.test` names; `scripts/gen-scan.py` makes large synthetic ones. `scripts/release.sh --snapshot` builds local archives; without `--snapshot` it builds the archives for a clean `v*` tag, but never tags or publishes.

The demo GIFs are recorded with [VHS](https://github.com/charmbracelet/vhs) against invented scans:

```sh
docs/demo/setup.sh && vhs docs/demo/quick-start.tape    # or extensions.tape, diff.tape
```

## License

MIT. See [LICENSE](LICENSE).
