# Scanner packs and adapters

scanparse reads a scan the way the scanner wrote it, then emits the shared
`observation`, `host`, `component` and `service` records the rest of the chain
uses. Nessus and nmap stay built in. Other formats are added as **scanner
packs**: declarative data for ordinary exports, or a trusted executable adapter
for a format that needs code.

This page is the contract for scanparse v0.2.0. It records the scanner-pack
schema version 1, the adapter protocol version 1, detection, trust and the
`scanners` command group. Steps 08.2 to 08.5 implement it behind the existing
commands; step 08.6 updates release notes and packaging only.

The direction is approved in `solo-rebuild/decisions/DECISION-LOG.md` D-056.
The step record is `solo-rebuild/decisions/08.1.md`.

## Built-ins and compatibility

Nessus and nmap are built-in scanner packs embedded in the binary. Their
behaviour does not change:

- `results`, `assets`, `items`, `merge` and `diff` read them as they do now.
- `hosts` and `scan` remain Nessus-only.
- `results --raw` and the lossless `nessus-result`, `nessus-host` and
  `nessus-scan` kinds remain Nessus-only.
- `assets --packages` remains Nessus-only.
- The `nessus-*` schema files and their historical `nessie` `$id`s do not
  change.

The built-in descriptors in `internal/scanner` become the built-in packs. The
commands keep their current routing and `--describe` answers. Existing golden
records and conformance tests are the compatibility check.

New and third-party packs emit **shared records only**. They cannot emit
`nessus-*` or another scanner's lossless kind. A built-in may carry lossless
kinds because it is embedded, reviewed and shipped with the binary; a local
pack cannot. Removing the built-in Nessus lossless surface is a separate
breaking decision, not part of this plan.

## Scanner pack schema version 1

A pack is one YAML 1.2 document, or one JSON object, with `schema_version: 1`.
The YAML authoring form is the usual one. The parser rejects anchors (`&`),
aliases (`*`), tags (`!`), merge keys (`<<`), duplicate keys, multiple
documents and non-scalar keys. A pack is at most 1 MiB, 32 levels deep and
10,000 nodes; the limits stop a small file from expanding into a large one.
Unknown members are rejected; members beginning `x-` are preserved in the
canonical form and content hash and have no meaning to scanparse.

A pack is one scanner, one input format and one parser. A scanner with two
export shapes publishes two packs with different ids; v1 has no multi-format
pack.

### Metadata

```yaml
schema_version: 1
id: acme
version: 1.0.0
name: Acme Scanner export
description: Reads the XML export written by Acme Scanner 3.x.
maintainer: Acme documentation team
license: Apache-2.0
homepage: https://docs.example.test/acme/export   # optional, never fetched
tags: [format:xml, vendor:acme]                    # optional
input: xml                                          # xml, json, jsonl or csv
```

| Member | Rule |
| --- | --- |
| `id` | The scanner name records carry. Lowercase `^[a-z][a-z0-9._-]{1,63}$`; immutable once installed. `nessus`, `nmap`, `scanparse` and `builtin`, and names beginning `scanparse.` or `builtin.`, are reserved. |
| `version` | A semver-looking authoring version: `^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`. |
| `name`, `description`, `maintainer`, `license` | Required, non-empty. |
| `homepage` | Optional HTTPS URL for attribution. scanparse never fetches it. |
| `tags` | Optional unique `key:value` strings. |
| `input` | Exactly one of `xml`, `json`, `jsonl`, `csv`. It names the parser and the `--describe` input format. |

A pack cannot declare `trust`, `enabled`, `builtin`, `verified` or `origin`.
Those are local install facts, not pack content. A pack that declares one is
rejected, not ignored.

### Detection

`detect` is a non-empty list of alternatives, at most eight. A pack matches when
any alternative matches; the alternative with the highest detection tier
[below](#detection-order-and-selection) decides its tier. Each alternative has
exactly one of `magic`, `xml`, `json` or `csv`.

```yaml
detect:
  - xml:
      roots: [AcmeScan]
```

| Alternative | Members | Match |
| --- | --- | --- |
| `magic` | `prefix` (UTF-8 string) or `prefix_hex` (hex string), exactly one; at most 64 bytes | The bytes at offset 0, after an optional UTF-8 BOM, equal the prefix. |
| `xml` | `roots` (1 to 8 unique local names), optional `namespace` (exact URI) | The XML root's local name is listed; when `namespace` is present, the root's namespace must equal it. |
| `json` | `keys` (up to 16 root member names) and/or `pointers` (up to 16 conditions); at least one | Every listed key is present in the root object and every pointer condition holds. |
| `csv` | `header` (1 to 256 unique column names) | The header row equals the list exactly, case-sensitive, after removing a UTF-8 BOM. |

A JSON pointer condition is:

```yaml
pointers:
  - {path: /format, equals: acme/export}
  - {path: /scan/tool, present: true}
  - {path: /version, type: string}
```

`path` is an RFC 6901 JSON Pointer, at most 256 bytes. Exactly one of `equals`
(a JSON string, number, boolean or null) or `present: true` is required;
`type` is optional and is one of `string`, `number`, `boolean`, `object`,
`array` or `null`. Numbers compare numerically; strings compare exactly.

Detection is bounded and never reads the whole input:

- magic: the first 64 bytes;
- XML root: the first 8 KiB of prolog, the existing `maxProlog` limit;
- JSON: the first complete root object, at most 1 MiB;
- JSONL: the first non-blank line, at most 1 MiB;
- CSV: the header line, at most 64 KiB.

An input that ends or exceeds a limit before a rule can be decided is an
identification error, not a silent mismatch. `--scanner` is the way to force a
choice.

The built-in signatures are reserved. A pack cannot declare the Nessus roots
(`NessusClientData_v2`, `NessusClientData`) or the nmap root (`nmaprun`), and
cannot use an id that collides with a built-in. This keeps a local pack from
shadowing an existing scan.

### Capabilities

```yaml
capabilities:
  stream: true       # results, items, merge and diff can read it
  assets: false      # `assets` can read it
  packages: false    # `assets --packages` has rows to add
```

At least one capability is true. `packages` requires `assets` and a
`mapping.packages` section. The shared kinds a scanner emits are derived from
its mapping and advertised by `--describe`; they are not a separate pack
member. A non-built-in pack's observations are inventory-only: `check_id` is
the scanner's own id, no downstream matching key is synthesized, and a
matching tool that does not know the scanner skips them.

A pack with `capabilities.stream` has a `mapping.stream` section. A pack with
`capabilities.assets` has a `mapping.assets` section. A pack with
`capabilities.packages` has a `mapping.packages` section. The sections may not
appear without the matching capability.

`lossless` is an optional top-level list of lossless kind names. It is valid
only for an embedded built-in pack, which alone may claim kinds such as
`nessus-result`, `nessus-host` and `nessus-scan`. A pack installed from a file
with a non-empty `lossless` is rejected when validated. The built-in Nessus pack
keeps its current list; the built-in nmap pack keeps an empty one.

### Mapping

A data pack maps its input to shared records with a bounded, declarative
mapping. There is no expression language, template, regex, shell, `eval`,
environment lookup, network call or import. The parser streams; it does not
hold the whole scan in memory.

```yaml
mapping:
  stream:
    - name: finding
      kind: observation
      foreach: /AcmeScan/hosts/host/findings/finding
      members:
        check_id: {path: id}
        title: {path: title}
        severity: {path: severity, values: {"3": high, "2": medium}, default: info}
        observed_at: {path: time, time: unix}
        target.host: {path: ../../name}
        target.ip: {path: ../../address}
        target.port: {path: port, type: integer}
        target.protocol: {path: protocol, values: {6: tcp, 17: udp}}
        evidence: {path: description, optional: true}
        cve: {path: cve, many: true}
```

#### Rules

A mapping section is a list of 1 to 64 rules. A rule has:

| Member | Rule |
| --- | --- |
| `name` | Optional stable name for diagnostics and `from` references; unique in the section. |
| `kind` | A shared kind the section allows: `observation` for `stream`; `host`, `component` or `service` for `assets`; `component` for `packages`. |
| `parent` | Optional name of an earlier rule in the same section. The rule runs inside each parent match, not at the document root. |
| `foreach` | Format-specific selection; see below. |
| `members` | 1 to 64 shared-member mappings; see below. |

`stream` rules emit observations. `assets` rules emit hosts, components and
services; a `component` or `service` rule may name a `host` rule as its parent
and copy the host's identity with `from`. `packages` rules emit software
components with `package.manager` set. Parent depth is at most four, and a
parent must appear before its children.

`foreach` selects the records:

- **XML:** an absolute location path from the document root, for example
  `/AcmeScan/hosts/host/findings/finding`. With `parent`, the path is relative
  to the parent element. A step is an element local name or `*`; `..` is
  allowed in relative paths; predicates are `[n]` (1-based position),
  `[@name]` or `[@name='value']` / `[@name="value"]`. At most 16 steps and four
  predicates per step. No `//`, axes, unions, functions or arithmetic.
- **JSON:** an RFC 6901 JSON Pointer. A `*` step selects every array element;
  a pointer without `*` must name an object (one record) or an array of objects
  (one record per element). With `parent`, the pointer is relative to the
  parent object. At most 16 steps. A literal member named `*` is not selectable
  in v1.
- **JSONL:** each non-blank line is one object. Omit `foreach` to emit one
  record per line; a pointer selects inside each line object, with the same
  rules as JSON. `parent` is not allowed.
- **CSV:** `foreach: rows` (or omitted). Each data row is one record; the header
  supplies the column names. `parent` is not allowed.

#### Members

`members` maps a shared member name to one value specification. Only members
defined by chainkit's shared schema for that kind are allowed, plus `x-*`
members. `kind`, `schema_version` and `scanner` are set by scanparse and cannot
be mapped. Unknown names are rejected when the pack is validated.

| Kind | Mappable members |
| --- | --- |
| `observation` | `check_id`, `title`, `target.host`, `target.ip`, `target.port`, `target.protocol`, `target.url`, `severity`, `cve`, `cwe`, `cvss.score`, `cvss.vector`, `product.name`, `product.cpe`, `product.version`, `product.fixed_version`, `evidence`, `observed_at`, `x-*`. |
| `host` | `hostname`, `aliases`, `ips`, `macs`, `type`, `observed_at`, `x-*`. |
| `component` | `type`, `hostname`, `ip`, `manufacturer`, `model`, `virtual`, `product`, `version`, `edition`, `build`, `cpe`, `product_id`, `release`, `backported`, `path`, `port`, `protocol`, `package.manager`, `package.architecture`, `detected`, `candidates`, `confidence`, `observed_at`, `x-*`. |
| `service` | `hostname`, `ip`, `port`, `protocol`, `name`, `product`, `version`, `observed_at`, `x-*`. |

A pack must declare every member the shared schema requires for its kind, so a
mapping cannot be structurally unable to produce a valid record. `observation`
requires `check_id`, `title` and `target.host`; `host` requires at least one of
`hostname`, `ips` or `macs`; `component` requires `type`, one of `hostname` or
`ip`, and one of `product`, `manufacturer`, `model`, `cpe` or `product_id`;
`service` requires `port`, `protocol`, and one of `hostname` or `ip`.

A value specification has exactly one source:

| Member | Rule |
| --- | --- |
| `path` | A format-specific path to one value. XML uses the relative path grammar above, ending at an element (its direct text), `@attribute` or `text()`. JSON and JSONL use a relative JSON Pointer. CSV uses a header name. |
| `from` | `<rule>.<member>` copies an already-mapped member from an ancestor rule. The source and target types must agree; a scalar target takes the first element of an array source, and an array target wraps a scalar source. `from` takes no other value member. |
| `value` | A JSON scalar constant. |

Optional modifiers:

| Member | Rule |
| --- | --- |
| `type` | `string` (default), `integer`, `number` or `boolean`. |
| `time` | `rfc3339`, `unix` or `unix_ms`; converts to RFC 3339 in UTC and implies a time value. |
| `trim` | Boolean, default false. Applies to strings. |
| `lowercase` | Boolean, default false. Applies to strings. |
| `many` | Boolean, default false. Collect every matching node or array element into an array, in source order, removing duplicates. |
| `split` | A non-empty separator string; splits one string into an array, trimming each piece and dropping empty pieces. Cannot combine with `many`. |
| `values` | A map from the source spelling to a shared value; scalar keys are stringified. A `null` value drops the member. |
| `default` | The value used when the source is missing or unmapped. |
| `optional` | Boolean, default false. A missing or null source omits the member instead of failing. |

When a source value is present but cannot be converted, when a required member
is missing, or when a value violates the shared schema, scanparse emits an
error `problem`, drops that record and keeps reading. The pack is not silently
repaired.

Records are emitted in document order; a parent record precedes its children.
v1 does not sort records across the input. A line longer than 16 MiB is
rejected with a `problem` under chainkit P1.6.

XML mapping is bounded too: at most 128 nested elements, 256 attributes per
element, 1 MiB of text in one element and 256 bytes in an element or attribute
name. Generic pack XML has no DTD, internal subset, external entity or custom
entity; only the five predefined entities and numeric character references are
accepted. The nmap parser keeps its existing fixed-doctype exception. CSV is
RFC 4180 with a comma, a header row, LF or CRLF and at most 256 columns; a
quoted field may contain a newline, and the problem line is the record's first
line. JSON and JSONL are UTF-8; each JSONL line and each mapped record is at
most 16 MiB; a JSONL line that is not an object is an input problem.

### Executable adapter reference

A complex format can use an executable adapter instead of a mapping. A pack has
exactly one of `mapping` or `adapter`; never both.

```yaml
adapter:
  command: scanparse-adapter-acme   # resolved from PATH; no path separators
  protocol: scanparse-adapter/1
  timeout_ms: 60000                 # 1000..600000, default 60000
  max_stdout_bytes: 268435456       # 1 MiB..1 GiB, default 256 MiB
  max_line_bytes: 16777216          # 1 KiB..16 MiB, default 16 MiB
  max_problems: 1000                 # 1..10000, default 1000
```

`command` is a program name, not a path: one executable on `PATH` with no
arguments and no shell. The recommended name is `scanparse-adapter-<id>`, so
the `scanparse-<verb>` namespace stays reserved for the existing verb
extensions; a pack that uses a `scanparse-` name should keep the `-adapter-`
part. A pack does not carry the executable in v1. An adapter pack still has
metadata, detection, capabilities and fixtures; the adapter parses the input
and emits shared records.

The adapter is trusted code. Installing, validating with `--run`, describing
with `--run` or using the pack executes it with the user's own permissions.
scanparse does not sandbox it and claims no sandbox. `scanners list` and plain
`scanners describe` do not execute an adapter; `--run` is the explicit consent.

### Fixtures

Every pack has 1 to 32 offline fixtures. A fixture is a clean relative path
inside the pack bundle; `..`, absolute paths, symlinks that leave the bundle
and paths that are not regular files are rejected. A fixture input, records
file or problems file is at most 16 MiB.

```yaml
fixtures:
  - name: basic
    input: fixtures/basic.xml
    records: fixtures/basic.jsonl
    problems: fixtures/basic.problems.jsonl   # optional
    exit: 0                                    # adapter fixtures only
```

For a data pack, `scanners validate` replays the mapping from the input and
compares the exact sequence of records (and `problems`, when present). For an
adapter pack, plain `scanners validate` checks structure and file integrity
only; `scanners validate --run` executes the trusted adapter and compares its
output and exit code. Fixtures are hand-written and invented, like the existing
scan fixtures: no real client scans, no network and no credentials.

### Canonical form and content hash

The canonical form is deterministic JSON of the complete parsed document:
object members sorted, compact, UTF-8, no comments or anchors. It includes
every `x-*` member, so an extension change changes the hash. The content hash
is `sha256:` plus the hex digest of those bytes. YAML comments, key order and
source formatting are not part of it.

The hash covers metadata, detection, capabilities, mapping or adapter
reference, fixture paths and limits. Fixture file contents are validated at
install and their hashes are recorded with the install, so a later edit is
detected even though it does not change the pack document's hash.

## Detection order and selection

Detection is content-based, not name-based. When a verb reads a scan and no
`--scanner` is given, scanparse evaluates every built-in and every enabled
installed pack, in this order:

1. **Built-in roots.** The Nessus roots and the nmap root are checked first and
   are exclusive. An installed pack cannot declare them.
2. **Magic prefix.** A byte-exact prefix at offset 0.
3. **XML root.** An exact root local name, plus the optional namespace rule.
4. **JSON pointers.** Every pointer condition holds in the first object.
5. **JSON keys.** Every listed key is present in the first object.
6. **CSV header.** The exact header list.

The highest tier with a match wins. A pack that matches at a lower tier does
not create ambiguity with a higher-tier match. Within one tier, exactly one
scanner must match:

- one match: that scanner is selected;
- no match: the input is unknown, and the error names the format and suggests
  `scanners list` or `--scanner`;
- more than one match: scanparse refuses with an ambiguity error that lists
  every candidate id, version and trust tier in sorted order, and suggests
  `--scanner <id>`. It emits no records from that input and exits 1.

There is no first-installed, alphabetical or trust-based tie-break. Hidden
precedence would make a scan's meaning depend on install order. Built-in
precedence is the one reserved exception, so an installed pack cannot change
how an existing Nessus or nmap scan is read.

`--scanner <id>` selects a built-in or installed enabled pack explicitly and
skips detection entirely. It is the documented escape from ambiguity and the
way to read a file whose detection metadata is missing or wrong. The selected
parser still validates the input and reports its own problems; it does not fall
back to another scanner. An unknown, disabled or non-installed id is a usage
error (2); a known scanner that cannot read the input is an input problem (1).

`--scanner` applies where a verb reads a scan: `results`, `assets`, `hosts`,
`scan`, and `items`/`merge`/`diff` when their input is a scan. It is a usage
error on a JSON Lines record stream, because a record already names its
scanner.

### Explicit selection and lossless flags

- `--raw` remains a Nessus-only request. With a pack that has no lossless
  kinds, scanparse reports an error problem and exits 1, as it does for nmap
  today.
- `hosts` and `scan` remain Nessus-only. A selected pack without the matching
  lossless kind gets the existing clear error.
- A data or adapter pack cannot emit a lossless kind, even if a mapping names
  it; pack validation rejects the name and adapter output validation refuses
  the record.

## Trust, install and enablement

Trust belongs to the installed pack record, not to the pack file. The tiers
match the source platform's vocabulary:

| Tier | Meaning |
| --- | --- |
| `built-in` | Embedded and reviewed with scanparse. Only the embedded origin can claim it. |
| `verified` | A person reviewed this exact content hash and attestation. |
| `local` | A pack the user authored and keeps on this machine. |
| `community` | Shared content from outside the project, reviewed before use. |
| `unknown` | The default after a fresh install; no trust decision has been made. |

Rules:

- A pack cannot declare trust, enabled state or origin. Those members are
  rejected with a specific problem, not ignored.
- `scanners install` validates first, then records the pack as `unknown` and
  **disabled** unless `--trust` and `--enable` are given. `--trust` accepts
  `local`, `community` or `verified`; `--trust built-in` is refused.
- `--enable` requires a trust tier other than `unknown`. Enabling an unknown
  pack is a usage error, not an implicit trust decision. A later reinstall with
  `--trust local` (or another tier) plus `--enable` records the change.
- The record validator enforces the same rule: a non-built-in install can never
  hold `built-in` trust.
- Trust is not confidence. A trusted pack with a weak mapping is still a weak
  mapping; the installed trust tier says who made the decision, not that the
  output is correct.
- Installing grants no network access and no execution. Data packs never
  execute. Adapter packs execute only when the user runs them, and then as
  trusted code with the user's permissions.
- The default environment contains no credentials. scanparse passes no secrets
  to an adapter and provides no network, proxy or auth settings. A pack cannot
  declare a request, URL endpoint, token, password or environment reference.
  Metadata `homepage` is text and is never fetched.

### Local install layout

The local registry is under
`${XDG_STATE_HOME:-$HOME/.local/state}/scanparse/scanners/`:

```text
scanners/index.json                 registry: id, version, hash, trust, enabled,
                                    origin path, fixture hashes, install time
scanners/index.lock                 flock for registry changes
scanners/<id>/pack.yaml             validated authoring copy
scanners/<id>/fixtures/...          validated fixture files
scanners/adapter-cache.json         cached --describe answer by path, size, mtime
```

The index is a single JSON document, replaced by a temporary file and rename
under `flock` (mode 0700 directories, 0600 files). One install exists per id.
Installing a different content hash for the same id validates the new pack
first, then replaces the old pack and fixtures atomically; the old version is
not kept as a second selectable release. Reinstalling the same hash updates
trust, enablement and fixture hashes in place. There is no scan-data migration:
removing a pack deletes its local files; it does not delete any records a user
already wrote to a file.

Built-in packs are never written to this registry. They cannot be installed
over, removed or disabled. `scanners list` shows them first with
`origin: "built-in"`, `trust: "built-in"`, `enabled: true` and the pinned hash.

## Adapter protocol version 1

An adapter is an executable referenced by an adapter pack. It is trusted code,
not data. The protocol is `scanparse-adapter/1`.

### `--describe` handshake

Run with `--describe` as its only argument, the adapter writes exactly one JSON
object on one line and exits 0 within 2 seconds, without reading stdin and
without side effects:

```json
{"protocol":"scanparse-adapter/1","scanner":"acme","version":"1.0.0","summary":"Parse Acme XML exports","input":["xml/acme"],"emits":["observation","problem"],"capabilities":{"stream":true,"assets":false,"packages":false},"limits":{"max_line_bytes":16777216,"max_output_bytes":268435456}}
```

Required members are `protocol`, `scanner`, `version` and `emits`. `protocol`
must be exactly `scanparse-adapter/1`; `scanner` must equal the pack id;
`version` is the adapter version; `emits` is a non-empty subset of the shared
kinds the pack's capabilities allow, plus `problem`. `summary`, `input` and
`limits` are informational. Unknown members are ignored and must not carry a
secret.

The answer is capped at 1 MiB, one line, with no embedded CR or LF. A timeout,
a larger answer, a non-zero exit or a malformed object makes the adapter
unusable. The host runs it in a private process group and kills the group at
the deadline. A successful answer is cached by executable path, size and
modification time; a changed executable invalidates the cache.

### Parsing

The host runs the adapter as:

```text
<command> --parse --scanner <id> --input <format>
```

It passes the scan bytes on stdin exactly as read: no file name, no
decompression, no trailing newline. It does not pass a path, arguments from the
scan, environment secrets or a writable data directory. The adapter writes JSON
Lines shared records to stdout and human diagnostics to stderr:

```text
{"kind":"observation","schema_version":1,"scanner":"acme","check_id":"A-1","title":"Example finding","target":{"host":"192.0.2.10","port":443,"protocol":"tcp"},"severity":"medium"}
{"kind":"problem","schema_version":1,"command":"scanparse","rule":"adapter.input","level":"warning","message":"A host row was skipped"}
```

Stdout rules:

- UTF-8 JSON Lines, one object per line, LF endings; a CRLF line is accepted.
- Only `observation`, `host`, `component`, `service` and `problem` are allowed,
  and only the kinds the pack's capabilities declare. A lossless `nessus-*`
  kind is a protocol violation.
- `scanner` on a non-problem record must equal the pack id. `schema_version`
  must be 1 or absent. Required members and value ranges follow chainkit's
  shared schemas. Members outside those schemas are refused unless they begin
  `x-`.
- A `problem` must be a valid chainkit problem. The host sets `command` to
  `scanparse` and preserves the adapter's `rule`, `level`, `message`, path and
  line. It also prints the standard stderr line for each new problem.
- A blank line is skipped.
- A line longer than the effective `max_line_bytes` is a protocol violation,
  not a record to skip.

The host validates each record as it streams. A valid JSON object that is not a
valid shared record is dropped with an error `problem` and the host keeps
reading (exit 1 at the end). Malformed JSON, a line over the limit, an unknown
kind, a non-`x-` unknown member or a wrong scanner is an adapter protocol
failure: the host stops, reports it and exits 3.

Stderr is for people, not protocol. The host reads it in bounded chunks,
forwards each line prefixed `scanparse: <id>: `, caps a line at 64 KiB and the
total at 1 MiB, and adds a warning problem if it truncates. Adapter problems
belong on stdout as `problem` records.

### Exit codes

| Adapter exit | Meaning | scanparse outcome |
| --- | --- | --- |
| 0 | Success, including warnings | 0, unless an error problem was emitted. |
| 1 | Input or data problems; good records may already be written | 1 |
| 2 | The adapter's own usage error | Treated as adapter failure; scanparse exits 3. |
| 3 | The adapter could not do the work | scanparse exits 3. |

Exit 1 may carry good records and problem records. Exit 2 or 3 must not follow
records: an adapter that writes records and then exits 2 or 3 is in violation;
the host reports it and exits 3. A timeout, the stdout output cap or a killed
process group is exit 3. A protocol version or `--describe` failure is also
exit 3.

### Limits and process handling

| Limit | Value |
| --- | --- |
| `--describe` time | 2 seconds |
| `--describe` bytes | 1 MiB, one line |
| Parse wall clock | `adapter.timeout_ms`, default 60 s, maximum 600 s |
| Stdout total | `adapter.max_stdout_bytes`, default 256 MiB, maximum 1 GiB |
| One stdout line | `adapter.max_line_bytes`, default and maximum 16 MiB |
| Problem records | `adapter.max_problems`, default 1000, maximum 10,000 |
| Stderr line / total | 64 KiB / 1 MiB, truncated with a warning |

The adapter runs in its own process group. On timeout, cancellation, a closed
stdout or a signal, the host sends `SIGKILL` to the group, waits 100 ms and
reports the failure. The host does not inherit extra file descriptors, does not
pass a terminal on stdin, and streams stdout one line at a time rather than
buffering the whole output. Environment is an allowlist: `PATH`, `LANG`,
`LC_ALL`, `TZ=UTC`, and `HOME`/`TMPDIR` pointing at a fresh mode-0700 temporary
directory that is removed afterwards. `SCANPARSE_BIN`, proxy variables and all
other variables are absent.

The working directory is that fresh temporary directory. The adapter gets no
input path and no persistent writable state. This is isolation for hygiene, not
a sandbox: the process can still read absolute paths and, as trusted code, can
attempt network or other system access. scanparse makes no sandbox claim and
provides no network or credentials by default. Adapters are expected to parse
the stdin they are given and not to contact the network.

## Shared records only

New and third-party packs have one output vocabulary: chainkit's shared
`observation`, `host`, `component` and `service` kinds, plus `problem`.
`scanparse-scanner` is scanparse's own administrative record for `scanners
list|describe`; it is not scan output and no pack may emit it.

The built-in Nessus lossless kinds remain available through `--raw`, `hosts`
and `scan` for now. They are not part of the extensible pack contract. A pack
that wants scanner-specific fields can use `x-*` members on a shared record,
but it cannot invent a new record kind. Lossless third-party kinds, or removal
of the built-in Nessus lossless surface, need a separate user decision.

## Command line

```
scanparse scanners list [--enabled] [--json]
scanparse scanners describe <id|file> [--run] [--json]
scanparse scanners validate <file>... [--run]
scanparse scanners install <file> [--trust local|community|verified] [--enable]
scanparse scanners enable <id> [--trust local|community|verified]
scanparse scanners remove <id>
scanparse <verb> --scanner <id> ...
```

- `scanners` with no subcommand prints the group help and exits 2, like other
  command groups.
- `list` shows built-ins, then installed packs. It never executes an adapter.
  A terminal shows a table (id, version, input, trust, enabled, origin, shared
  kinds, lossless); a pipe or `--json` emits one `scanparse-scanner` record per
  scanner. `--enabled` filters to enabled packs.
- `describe <id>` shows a built-in or installed pack. `describe <file>`
  validates the file without installing it and reports `origin: "file"`,
  `trust: "unknown"`, `enabled: false`. An argument that names an existing file
  is treated as a file; otherwise it is an id. `--run` performs the adapter
  `--describe` handshake, after printing the trusted-code warning; without it,
  an adapter is shown as `adapter.status: "not-run"`.
- `validate <file>...` runs the same checks as install, then replays fixtures
  for data packs. It does not install, enable or fetch. With `--run`, adapter
  fixtures are executed. Success is silence and exit 0; failures are
  `problem` records on stdout and a stderr line each, exit 1.
- `install <file>` validates, copies the pack and fixtures into the registry,
  and records it disabled by default. It warns, once per install, that an
  adapter pack is trusted code. It does not run the adapter.
- `enable <id>` records a local trust decision (`local`, `community` or
  `verified`) and enables the pack. Enabling without a trust tier, or with
  `builtin`/`unknown`, is a usage error (2). Built-ins are always enabled.
- `remove <id>` removes a local install and its fixtures. Built-ins are refused
  (usage error 2); an unknown id is an input problem (1). No records are
  stored by scanparse, so there is nothing else to orphan.
- `scanners --help` lists the group and every subcommand. Each subcommand has
  its own example; `scanparse <verb> --help` documents `--scanner`.

`scanparse-scanner` is schema version 1:

```json
{"kind":"scanparse-scanner","schema_version":1,"id":"acme","version":"1.0.0","name":"Acme Scanner export","input":"xml","origin":"local","trust":"local","enabled":true,"content_hash":"sha256:...","adapter":null,"capabilities":{"stream":true,"assets":false,"packages":false},"shared_kinds":["observation"]}
```

`adapter` is `null` for a data or built-in pack; for an adapter pack it is
`{command, protocol, status}` where `status` is `not-run`, `ok` or the reason
the handshake failed. `lossless` is included when non-empty. Unknown members
are preserved by readers. The `version` record advertises
`scanparse-scanner: 1` once the commands ship.

### Examples

```sh
# Built-ins need no setup; name the scanner only to pin it.
scanparse results scan.nessus
scanparse assets --scanner nmap scan.xml

# Install a data pack disabled and unknown, then make both decisions.
scanparse scanners list
scanparse scanners validate ./acme/pack.yaml
scanparse scanners install ./acme/pack.yaml --trust local --enable
scanparse scanners enable acme --trust local

# Detection is content-based. If two packs match, the error lists every
# candidate and refuses to pick one.
scanparse results acme-export.xml
scanparse results --scanner acme acme-export.xml

# An executable adapter is trusted code. No administrative command runs it;
# --run is the explicit consent for describe and fixture replay.
scanparse scanners describe acme-adapter
scanparse scanners describe acme-adapter --run
scanparse scanners validate ./acme-adapter/pack.yaml --run
scanparse results --scanner acme-adapter export.bin
```

> [!WARNING]
> An adapter pack executes the program named in its `adapter.command` with
> your permissions. scanparse bounds time, output and environment and kills the
> process group, but it does not sandbox the adapter. Install, enable and run
> only code you trust.

### Exit codes and problems

The existing contract is unchanged: 0 success; 1 input or data problems, with
`problem` records and stderr lines; 2 usage errors; 3 the command could not do
the work. New cases:

| Case | Code |
| --- | --- |
| Unknown, disabled or not-installed `--scanner` id | 2 |
| `--scanner` with a record stream | 2 |
| `--trust built-in`, or `--enable` with `unknown` trust | 2 |
| Remove a built-in | 2 |
| Ambiguous detection | 1 |
| Unknown scanner or XML root | 1 |
| Pack validation failure | 1 |
| Mapping/model violation in one record | 1, record dropped, reading continues |
| Adapter `--describe` failure, protocol mismatch, timeout, output cap | 3 |
| Adapter exit 2 or 3 | 3 |
| Adapter exit 1, or an error problem | 1 |

Pack problems use `rule` values beginning `pack.` (`pack.metadata`,
`pack.detect`, `pack.mapping`, `pack.trust`, `pack.fixture`); adapter problems
use `adapter.` (`adapter.describe`, `adapter.protocol`, `adapter.output`,
`adapter.record`, `adapter.timeout`, `adapter.exit`). `command` is
`scanparse`. The path is the pack or input file; line and column are included
when the format knows them.

## Versioning and migration

- **Pack schema:** version 1. A breaking change to metadata, detection,
  mapping or hash meaning increments it; a reader refuses a version it does not
  know. Additive optional members that keep the old meaning are a minor/patch
  pack version, not a schema bump. A changed mapping or detection meaning is a
  major pack version even if the schema stays 1.
- **Adapter protocol:** `scanparse-adapter/1`. An adapter advertises it in
  `--describe`; an unknown protocol is refused. A future version is a new
  string and a separate host implementation.
- **Scanner id:** immutable. A changed id is a new scanner; installed data and
  `x-*` consumers key on it.
- **Content hash:** changes with any canonical document change. The install
  record keeps id, version and hash, so a local edit is visible.
- **Built-in packs:** hashes are pinned in tests. A built-in change needs the
  same review as a code change and must keep the existing record output.
- **`scanparse-scanner`:** schema version 1; additive members only. It is
  administrative metadata, not a scan record.

Migration from the old closed parser is intentionally small because it had no
pack registry: replace an external converter with a validated data pack or a
trusted adapter, and keep consuming the same shared records.

- Existing Nessus/nmap commands, flags, records and exit codes are unchanged.
  `--raw`, `hosts`, `scan` and `assets --packages` keep their current meaning.
- An unknown XML root still exits 1; its message gains the `scanners list` and
  `--scanner` hints.
- Existing `scanparse-<verb>` extensions are unchanged and remain separate from
  scanner adapters. The recommended `scanparse-adapter-<id>` name also matches
  the `scanparse-<verb>` discovery prefix, so `scanners` and the scan-reading
  verbs suppress extension discovery: an adapter cannot run as a command there
  or shadow `--scanner`. `help` and other verbs still list it as an extension.
- There is no migration of a third-party parser into a pack: a user replaces
  the external converter with a validated pack or adapter and keeps the shared
  records. A pack that wants lossless output is refused; that is a future
  decision.
- Step 08.2 moved the closed table to a registry without changing built-in
  output. 08.3 added data packs and `list|describe|validate|install`; 08.4 added
  adapters and trust; 08.5 added `--scanner`, ambiguity tests, help, docs and the
  end-to-end fixtures. 08.6 adds release notes and packaging only; no tag or
  release happens in this plan.

Upgrading an existing v0.1.0 install needs no state, config or record
migration. `install.sh` replaces the binaries and the four starter extensions
in place, and v0.1.0 kept no scanner state, so there is no registry or pack to
carry over. The first `scanners install` creates
`${XDG_STATE_HOME:-$HOME/.local/state}/scanparse/scanners/`. Nessus and nmap
output, `--raw`, `hosts`, `scan` and `assets --packages` stay as they were in
v0.1.0; ndjson consumers see the same record kinds and exit codes. The release
archive now also carries this page as `docs/scanners.md`.

## Tests and fixtures

The check covers:

- **Pack validation:** valid XML, JSON, JSONL, CSV and adapter packs; missing or
  unknown metadata; reserved ids and roots; bad version, detection, mapping
  member, shared member, type, time, values/default, adapter command and limits;
  `trust`/`enabled`/`origin` self-promotion; non-built-in `lossless`; anchors,
  aliases, tags, duplicate keys and oversized packs; canonical hash stability
  across comments and member order and change detection.
- **Detection:** every tier, built-in precedence, one-match selection,
  ambiguity listing, unknown input, truncated/bounded prefixes, `--scanner`
  override for each format, and the usage/input exit-code split.
- **Mapping:** XML, JSON, JSONL and CSV happy paths; parent/`from`; required and
  optional members; integer, number, boolean, time, `values`, `default`,
  `many`, `split`, `trim`, `lowercase`; duplicate removal; schema-invalid
  records becoming problems; document order; the 16 MiB line cap; XML depth,
  attribute and entity limits; CSV quoting and duplicate headers.
- **Adapters:** a fake adapter that implements `--describe` and `--parse`;
  protocol and scanner mismatch; wrong kind; `nessus-*` refusal; unknown
  non-`x-` member; malformed JSON; line and output caps; timeout and process
  group kill; stderr cap; exit 0/1/2/3; environment allowlist; temporary
  working directory; no secrets in describe. No test uses the network.
- **CLI:** list built-ins and installs; describe by id and file; validate with
  and without `--run`; install defaults to unknown/disabled; enable requires
  trust; built-in remove refused; same-hash reinstall is idempotent; `--json`
  records; exit codes and problem rules.
- **Compatibility:** every existing scanparse test and golden record, the
  chainkit conformance runner and the local packaging check pass unchanged;
  Nessus `--raw`/`hosts`/`scan` and nmap output are byte-identical.
- **Fixtures:** the hand-written Acme XML proof pack and its golden records
  under `testdata/scanners/acme/`, replayed by `scanners validate` and
  `TestProofPackMatchesGolden`. Adapter tests write their fake
  `scanparse-adapter-acme` script in a temporary directory, so no executable
  fixture is committed. XML, JSON, JSONL and CSV mappings use invented
  documents in the test files. All names, addresses and products are invented
  and use documentation addresses and `example.test`. No real scan is
  committed or quoted.

The check is `scripts/check.sh`: gofmt, vet, the Go tests, the chainkit
conformance runner and `scripts/test-packaging.sh`, which builds both snapshot
archives twice, verifies `SHA256SUMS` and the layout, installs with `--prefix`
and `--bin-dir`, and reads the Nessus, nmap and Acme fixtures with the
installed binary.
