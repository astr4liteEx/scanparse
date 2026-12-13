// Package app is scanparse's command line on chainkit: the tool description and
// the source, grouping and comparison commands.
package app

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// version is the release version; the release script stamps it from the tag
// and a checkout build keeps 0.2.0.
var version = "0.2.0"

// Run executes scanparse with the arguments after the program name and returns
// its exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	t := newTool()
	if extensionFreeInvocation(args) {
		// `scanners` and the scan-reading verbs are not verb-extension
		// dispatchers. Disable discovery so a recommended
		// `scanparse-adapter-<id>` executable on PATH is not described (and
		// therefore executed) by an administrative command or shadow a
		// `--scanner` selection. Top-level verbs and `help` still discover
		// the existing `scanparse-<verb>` namespace.
		t.Path = "/__scanparse_no_extensions__"
	}
	if hasJSON(args) {
		// --json was given before the extension name, so its arguments no
		// longer carry it; do not draw its records as tables.
		t.RunExtension = passthroughExtension
	}
	return cli.Run(ctx, t, args, stdin, stdout, stderr)
}

// extensionFreeInvocation reports whether the first command reads scans or
// administers scanners. Those commands do not dispatch to a verb extension.
func extensionFreeInvocation(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "scanners", "results", "assets", "hosts", "scan", "items", "merge", "diff":
			return true
		}
		return false
	}
	return false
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
		SchemaVersions: map[string]int{
			"observation":       1,
			"host":              1,
			"service":           1,
			"component":         1,
			"nessus-result":     1,
			"nessus-item":       1,
			"nessus-host":       1,
			"nessus-scan":       1,
			"nessus-service":    1,
			"scanparse-scanner": 1,
		},
		RunExtension: runExtension,
		Commands: []*cobra.Command{
			resultsCommand(),
			hostsCommand(),
			scanCommand(),
			assetsCommand(),
			scannersCommand(),
			tableCommand(),
			itemsCommand(),
			mergeCommand(),
			diffCommand(),
		},
	}
}

// resultsAnnotations are the pipeline metadata `results` advertises: it
// reads every scanner's XML and emits observations, or Nessus's lossless
// result with --raw.
func resultsAnnotations() map[string]string {
	return map[string]string{
		cli.InputAnnotation:  scanner.Inputs(scanner.Streamable()),
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  record.RoleSource,
		cli.EmitsAnnotation:  "observation,nessus-result",
	}
}

// losslessAnnotations are the metadata for a source command that reads and
// emits one scanner's lossless kind.
func losslessAnnotations(kind string) map[string]string {
	var owners []scanner.Scanner
	for _, s := range scanner.All() {
		if s.Descriptor().HasLossless(kind) {
			owners = append(owners, s)
		}
	}
	return map[string]string{
		cli.InputAnnotation:  scanner.Inputs(owners),
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  record.RoleSource,
		cli.EmitsAnnotation:  kind,
	}
}
