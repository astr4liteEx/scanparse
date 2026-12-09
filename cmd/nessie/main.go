// Command nessie reads Nessus scans and emits what is in them as JSON Lines
// records. See README.md.
package main

import (
	"context"
	"os"

	"github.com/astr4liteEx/nessie/internal/app"
)

func main() {
	os.Exit(app.Run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
