// The Go rewrite of nessie. Step 5.1 puts the parser's results, hosts and
// scan verbs on chainkit's command layer; later steps add the rest.
module github.com/astr4liteEx/nessie

go 1.27.0

require (
	github.com/astr4liteEx/chainkit v0.0.0
	github.com/spf13/cobra v1.10.2
)

replace github.com/astr4liteEx/chainkit => ../chainkit
