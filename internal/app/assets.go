package app

import (
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/assets"
	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/pack"
	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// assetsCommand is `scanparse assets`: one host, then its components and
// services. It reads the scan itself because the plugin output, where most
// versions are, is needed.
func assetsCommand() *cobra.Command {
	var packages bool
	var plain bool
	var scannerID string
	cmd := &cobra.Command{
		Use:         "assets [<scan>...]",
		Short:       "Emit host, component and service records for every Host",
		Example:     "scanparse assets [--packages] [--plain] <scan>... | -",
		Annotations: assetAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "assets", scannerID, profileAssets, plain, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, p *pack.Pack, d *diag.Diag) error {
				if p != nil {
					if p.Adapter != nil {
						if !p.Capabilities.Assets {
							d.Error(diag.Path(path), string(p.ID)+" has no asset adapter")
							return nil
						}
						if packages && !p.Capabilities.Packages {
							d.Warning(diag.Path(path), string(p.ID)+" has no package lists; --packages has no effect")
						}
						run := p.RunAdapter(w, path, src, map[string]bool{"host": true, "component": true, "service": true}, d, cmd.ErrOrStderr())
						return adapterError(run)
					}
					p.EmitAssets(w, path, src, packages, d)
					return nil
				}
				if !desc.Assets {
					d.Error(diag.Path(path), "assets does not read "+string(desc.Name)+" scans")
					return nil
				}
				if desc.Name == scanner.Nmap {
					if packages {
						d.Warning(diag.Path(path), "nmap has no package lists; --packages has no effect")
					}
					writeNmapAssets(w, path, src, d)
					return nil
				}
				if !desc.HasLossless("nessus-result") {
					d.Error(diag.Path(path), string(desc.Name)+" has no asset mapper")
					return nil
				}
				writeAssets(w, path, src, packages, d)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&packages, "packages", false, "Include each host's installed package list as software components")
	addPlainFlag(cmd, &plain)
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

func assetAnnotations() map[string]string {
	var emits []string
	for _, s := range scanner.AssetScanners() {
		for _, kind := range s.Descriptor().SharedKinds {
			if !slices.Contains(emits, kind) {
				emits = append(emits, kind)
			}
		}
	}
	return map[string]string{
		cli.InputAnnotation:  scanner.Inputs(scanner.AssetScanners()),
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  ckrecord.RoleSource,
		cli.EmitsAnnotation:  strings.Join(emits, ","),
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
