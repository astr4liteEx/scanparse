# Shared by nessie's starter extensions. Run with: jq -nrR -L <dir> 'include "nessie"; ...'
#
# Lines are read raw and parsed here, so a record can be printed as the
# line it arrived as: jq -c would rewrite its escapes ("\u00e9" as "é"),
# and records nessie passes on must come out byte for byte.

# lines($name; f): f runs on {raw, rec, line} for each JSON object on the
# input except problem records, which pass through unchanged. Blank lines
# are skipped; malformed lines are reported on stderr as
# "<name>: -:<line>: not a JSON object". Their problem records follow all
# other output; then the run exits 1.
def lines($name; f):
  foreach ((inputs | {raw: ., line: input_line_number}), {end: true}) as $in ({problems: []};
    .emit = null | .msg = null
    | if $in.end then .end = true
      elif ($in.raw | test("^\\s*$")) then .
      else (try ($in.raw | fromjson) catch null) as $rec
        | if ($rec | type) == "object" then .emit = ($in + {rec: $rec})
          else .problems += [{kind: "problem", path: "-", line: $in.line, rule: "input",
                              level: "error", message: "not a JSON object", command: $name}]
               | .msg = "\($name): -:\($in.line): not a JSON object\n" end
      end;
    if .end then (.problems[] | tojson), (if (.problems | length) > 0 then "" | halt_error(1) else empty end)
    elif .msg then (.msg | stderr | empty)
    elif .emit then (if .emit.rec.kind == "problem" then .emit.raw else (.emit | f) end)
    else empty end
  );

# A Host as one name: fqdn, else ip, else name (empty values skipped).
def host_label: [.fqdn, .ip, .name] | map(select(. != null and . != "")) | first // "";

# An IPv4 address as a number, or null.
def ipv4: if type == "string" and test("^\\d{1,3}(\\.\\d{1,3}){3}$")
  then split(".") | map(tonumber) | if all(. < 256) then .[0] * 16777216 + .[1] * 65536 + .[2] * 256 + .[3] else null end
  else null end;

# True when the IPv4 address $ip is inside $cidr ("a.b.c.d/n").
def in_cidr($ip; $cidr):
  ($cidr | split("/")) as [$net, $bits]
  | ($bits | tonumber) as $b
  | pow(2; 32 - $b) as $size
  | ($ip | ipv4) as $i | ($net | ipv4) as $n
  | $i != null and $n != null and (($i / $size) | floor) == (($n / $size) | floor);

# A Host matches a --host value: equal to its name, ip or fqdn (fqdn
# ignoring case and a trailing dot), or for a CIDR, its ip inside it.
def host_is($v):
  if ($v | contains("/")) then in_cidr(.ip // .name; $v)
  else .name == $v or .ip == $v
    or (((.fqdn // "") | ascii_downcase | rtrimstr(".")) == ($v | ascii_downcase | rtrimstr(".")) and $v != "")
  end;

# A lossless nessus-result's shared view, enough for filter and search.
def nessus_observation:
  ({host: (.host.fqdn // .host.ip // .host.name // "")}
   + (if .host.ip then {ip: .host.ip} else {} end)
   + (if (.port // 0) > 0 then {port: .port} else {} end)
   + (if (.protocol == "tcp" or .protocol == "udp") then {protocol: .protocol} else {} end)) as $target
  | {kind: "observation", scanner: "nessus",
     check_id: (.plugin_id | tostring), title: .plugin_name,
     severity: (["info", "low", "medium", "high", "critical"][.severity]),
     target: $target,
     cve: (.elements.cve // []),
     family: (.plugin_family // ""),
     exploit_available: (((.elements.exploit_available // [])[0]) == "true"),
     evidence: (.plugin_output // null)};

# The shared view of either kind; other kinds are left alone.
def as_observation:
  if .kind == "observation" then .
  elif .kind == "nessus-result" then nessus_observation
  else . end;

# A shared target matches a --host value: target.host or target.ip equal,
# fqdn ignoring case and a trailing dot, or an IPv4 CIDR containing ip.
def target_host_is($v):
  . as $t
  | if ($v | contains("/")) then in_cidr(($t.ip // $t.host); $v)
    else ($t.host == $v or $t.ip == $v
      or (((($t.host // "") | ascii_downcase | rtrimstr(".")) == ($v | ascii_downcase | rtrimstr("."))) and $v != ""))
    end;

# A severity name as Nessus's 0-4; numbers pass through.
def severity_rank:
  if type == "number" then .
  elif type == "string" then ({"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[.] // null)
  else null end;

# filter's test on a shared observation. $c holds the flags, each a list
# (OR within a list); the flags given must all match (AND across flags).
def matches_observation($c):
  . as $r
  | ($c.check_id | length == 0 or any(.[]; . == $r.check_id))
  and ($c.family | length == 0 or any(.[]; ascii_downcase == (($r.family // "") | ascii_downcase)))
  and ($c.host | length == 0 or any(.[]; . as $h | $r.target | target_host_is($h)))
  and ($c.port | length == 0 or any(.[]; . == ($r.target.port // 0)))
  and ($c.protocol | length == 0 or any(.[]; ascii_downcase == (($r.target.protocol // "") | ascii_downcase)))
  and ($c.cve | length == 0 or any(.[] | ascii_upcase; . as $v | any(($r.cve // [])[]; ascii_upcase == $v)))
  and ($c.min_severity == null or (($r.severity | severity_rank) != null and ($r.severity | severity_rank) >= $c.min_severity))
  and ($c.max_severity == null or (($r.severity | severity_rank) != null and ($r.severity | severity_rank) <= $c.max_severity))
  and ($c.exploit_available | not or (($r.exploit_available // false)));

# filter's test. $c holds the flags, each a list (OR within a list); the
# flags given must all match (AND across flags).
def matches($c):
  . as $r
  | ($c.plugin_id | length == 0 or any(.[]; . == $r.plugin_id))
  and ($c.family | length == 0 or any(.[]; ascii_downcase == ($r.plugin_family | ascii_downcase)))
  and ($c.host | length == 0 or any(.[]; . as $h | $r.host | host_is($h)))
  and ($c.port | length == 0 or any(.[]; . == $r.port))
  and ($c.protocol | length == 0 or any(.[]; ascii_downcase == $r.protocol))
  and ($c.cve | length == 0 or any(.[] | ascii_upcase; . as $v | any(($r.elements.cve // [])[]; ascii_upcase == $v)))
  and ($c.min_severity == null or $r.severity >= $c.min_severity)
  and ($c.max_severity == null or $r.severity <= $c.max_severity)
  and ($c.exploit_available | not or (($r.elements.exploit_available // [])[0] == "true"));

# search's test: $re (Oniguruma, with $flags) against the members named in
# $in, or by default plugin_name, every elements value and plugin_output.
# A name in $in is plugin_name, plugin_output, svc_name or an element.
def found($re; $flags; $in):
  . as $r
  | if ($in | length) == 0
    then [$r.plugin_name, ($r.elements | .[] | .[]), $r.plugin_output]
    else [$in[] as $m | if ($m | IN("plugin_name", "plugin_output", "svc_name")) then $r[$m] else ($r.elements[$m] // [])[] end]
    end
  | any(.[] | select(type == "string"); test($re; $flags));
