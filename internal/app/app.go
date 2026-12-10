// Package app is scanparse's command line on chainkit: the tool description and
// the source, grouping and comparison commands.
package app

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	"github.com/astr4liteEx/chainkit/record"
)

// version is the release in Cargo.toml; release builds are tagged v<version>.
const version = "0.1.0"

// Run executes scanparse with the arguments after the program name and returns
// its exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	t := newTool()
	if hasJSON(args) {
		// --json was given before the extension name, so its arguments no
		// longer carry it; do not draw its records as tables.
		t.RunExtension = passthroughExtension
	}
	return cli.Run(ctx, t, args, stdin, stdout, stderr)
}

// hasJSON reports whether --json was given before --.
func hasJSON(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--json" || arg == "--json=true" {
			return true
		}
	}
	return false
}

// newTool describes scanparse to chainkit. Commands are built afresh for every
// run, as cli.Tool expects.
func newTool() *cli.Tool {
	return &cli.Tool{
		Name:    "scanparse",
		Summary: "Read Nessus scans and emit what is in them as records",
		Long: "scanparse reads Nessus scans and emits what is in them as JSON Lines records.\n\n" +
			"Each source command reads XML only, from files or stdin; at most one input may be -.\n" +
			"A compressed scan: zcat scan.nessus.gz | scanparse results",
		Version: version,
		Format:  2, // NessusClientData_v2, report's format
		SchemaVersions: map[string]int{
			"observation":    1,
			"host":           1,
			"service":        1,
			"component":      1,
			"nessus-result":  1,
			"nessus-item":    1,
			"nessus-host":    1,
			"nessus-scan":    1,
			"nessus-service": 1,
		},
		RunExtension: runExtension,
		Commands: []*cobra.Command{
			resultsCommand(),
			hostsCommand(),
			scanCommand(),
			assetsCommand(),
			tableCommand(),
			itemsCommand(),
			mergeCommand(),
			diffCommand(),
		},
	}
}

// sourceAnnotations are the pipeline metadata a Nessus-only source command
// advertises.
func sourceAnnotations() map[string]string {
	return map[string]string{
		cli.InputAnnotation:  "xml/nessus",
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  record.RoleSource,
	}
}

// scanSourceAnnotations are the metadata for a command that detects the
// scanner from the XML root: xml/scan is the scanner-neutral format name.
func scanSourceAnnotations() map[string]string {
	return map[string]string{
		cli.InputAnnotation:  "xml/scan",
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  record.RoleSource,
	}
}
