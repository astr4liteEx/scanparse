package app

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/assets"
	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// assetsCommand is `scanparse assets`: one host, then its components and
// services. It reads the scan itself because the plugin output, where most
// versions are, is needed.
func assetsCommand() *cobra.Command {
	var packages bool
	var plain bool
	cmd := &cobra.Command{
		Use:         "assets [<scan>...]",
		Short:       "Emit host, component and service records for every Host",
		Example:     "scanparse assets [--packages] [--plain] <scan>... | -",
		Annotations: assetAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "assets", profileAssets, plain, func(w io.Writer, path string, src io.Reader, scanner input.Scanner, d *diag.Diag) {
				if scanner == input.ScannerNmap {
					if packages {
						d.Warning(diag.Path(path), "nmap has no package lists; --packages has no effect")
					}
					writeNmapAssets(w, path, src, d)
					return
				}
				writeAssets(w, path, src, packages, d)
			})
		},
	}
	cmd.Flags().BoolVar(&packages, "packages", false, "Include each host's installed package list as software components")
	addPlainFlag(cmd, &plain)
	return cmd
}

func assetAnnotations() map[string]string {
	return map[string]string{
		cli.InputAnnotation:  "xml/scan",
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  ckrecord.RoleSource,
		cli.EmitsAnnotation:  "host,component,service",
	}
}

func writeAssets(w io.Writer, path string, src io.Reader, packages bool, d *diag.Diag) {
	c := assets.New(path)
	c.Packages = packages
	v := &assetsOut{c: c, path: path, d: d}
	// A broken-off scan still yields what was read: this is a source, and the
	// problem record is what stops a writer downstream.
	nessus.Parse(src, path, nessus.Options{Output: true}, v, d)
	// Finishing the hosts discovers the rest of the contradictions.
	records := c.Records()
	for _, warning := range c.Warnings() {
		d.WarningProblem(diag.Path(path), warning)
	}
	for _, rec := range records {
		if err := ckrecord.Emit(w, rec); err != nil {
			d.Error(diag.Path(path), "can't write: "+err.Error())
			return
		}
	}
}

// assetsOut feeds one scan into an assets collector.
type assetsOut struct {
	nessus.Noop
	c    *assets.Collector
	path string
	d    *diag.Diag
}

func (o *assetsOut) Report(name *string) { o.c.SetReport(name) }

func (o *assetsOut) Host(h *nessus.Host) {
	if err := o.c.AddHost(h); err != nil {
		o.d.Error(diag.Path(o.path), err.Error())
	}
}

func (o *assetsOut) Item(_ *nessus.Host, it nessus.ReportItem) { o.c.AddItem(it) }
