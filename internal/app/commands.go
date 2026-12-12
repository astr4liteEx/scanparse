package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/pack"
	"github.com/astr4liteEx/scanparse/internal/scanner"
	"github.com/astr4liteEx/scanparse/internal/verbs"
)

// source writes the records of one scan. desc is the parsed XML root's
// scanner descriptor; an unknown root is an error before a source runs.
type source func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, p *pack.Pack, d *diag.Diag)

// resultsCommand is `scanparse results`: one observation per Nessus Result or
// nmap NSE script, or one lossless nessus-result per ReportItem with --raw.
func resultsCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "results [<scan>...]",
		Short:       "Emit one observation per Result or NSE script, or a lossless nessus-result with --raw",
		Example:     "scanparse results [--raw] [--output] [--plain] [--min-severity S] <scan>... | -",
		Annotations: resultsAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := nessus.Options{Output: output}
			if minSeverity != "" {
				sev, ok := nessus.ParseSeverity(minSeverity)
				if !ok {
					return cli.Usagef("results: --min-severity %q is not 0-4 or info, low, medium, high, critical", minSeverity)
				}
				opts.MinSeverity = &sev
			}
			return runSources(cmd, args, "results", profileResults, plain, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, p *pack.Pack, d *diag.Diag) {
				if p != nil {
					if raw {
						d.Error(diag.Path(path), string(p.ID)+" has no lossless record kind; --raw is for Nessus scans")
						return
					}
					p.EmitStream(w, path, src, d)
					return
				}
				if !desc.Stream {
					d.Error(diag.Path(path), "results does not read "+string(desc.Name)+" scans")
					return
				}
				if desc.Name == scanner.Nmap {
					if raw {
						d.Error(diag.Path(path), "nmap scans have no lossless record kind; --raw is for Nessus scans")
						return
					}
					writeNmapResults(w, path, src, output, opts.MinSeverity, d)
					return
				}
				if !desc.HasLossless("nessus-result") {
					d.Error(diag.Path(path), string(desc.Name)+" has no result records")
					return
				}
				verbs.Results(w, path, src, opts, d, raw)
			})
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Emit the lossless nessus-result records instead of observations")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	addPlainFlag(cmd, &plain)
	return cmd
}

// hostsCommand is `scanparse hosts`: one nessus-host per ReportHost.
func hostsCommand() *cobra.Command {
	var plain bool
	cmd := &cobra.Command{
		Use:         "hosts [<scan.nessus>...]",
		Short:       "Emit one record per Host, with every HostProperties tag",
		Example:     "scanparse hosts [--plain] <scan.nessus>... | -",
		Annotations: losslessAnnotations("nessus-host"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "hosts", profileHosts, plain, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, _ *pack.Pack, d *diag.Diag) {
				if !desc.HasLossless("nessus-host") {
					d.Error(diag.Path(path), string(desc.Name)+" has no nessus-host records; use `scanparse assets` for shared hosts")
					return
				}
				verbs.Hosts(w, path, src, d)
			})
		},
	}
	addPlainFlag(cmd, &plain)
	return cmd
}

// scanCommand is `scanparse scan`: one nessus-scan summary per file.
func scanCommand() *cobra.Command {
	return &cobra.Command{
		Use:         "scan [<scan.nessus>...]",
		Short:       "Summarise each scan: names, server preferences, counts and scanner version",
		Example:     "scanparse scan <scan.nessus>... | -",
		Annotations: losslessAnnotations("nessus-scan"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "scan", profileScan, false, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, _ *pack.Pack, d *diag.Diag) {
				if !desc.HasLossless("nessus-scan") {
					d.Error(diag.Path(path), string(desc.Name)+" has no scan-summary record kind; read its hosts and services with `scanparse assets`")
					return
				}
				verbs.Scan(w, path, src, d)
			})
		},
	}
}

// runSources reads every named scan, or stdin when none is named. Problems
// go to stderr as they happen and to stdout after every good record, as the
// Rust version does.
func runSources(cmd *cobra.Command, args []string, verb string, profile tableProfile, plain bool, each source) error {
	names, err := input.Names(args, cli.IsTerminal(cmd.InOrStdin()))
	if err != nil {
		return cli.Usagef("%s: %v", verb, err)
	}
	out, err := newOutput(cmd, plain, profile)
	if err != nil {
		return err
	}
	d := diag.New(cmd.ErrOrStderr())
	w := out.Writer()
	for _, name := range names {
		if !eachScanInput(w, name, cmd.InOrStdin(), verb, each, d) {
			break
		}
	}
	out.problems(d)
	return out.Finish(d)
}

// eachScanInput opens one input, refuses what a scan-only verb can't read,
// and runs the verb on a scan. It returns false when the output closed.
func eachScanInput(w io.Writer, name string, stdin io.Reader, verb string, each source, d *diag.Diag) bool {
	src, err := input.Open(name, stdin)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return true
	}
	defer src.Close()
	br := bufio.NewReaderSize(src, 2<<20)
	format, err := input.Sniff(br)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return true
	}
	switch format.Kind {
	case input.XML:
		s, ok := scanner.Lookup(format.Scanner)
		if !ok {
			p, err := detectPack(br, format, d)
			if err != nil {
				d.Error(diag.Path(name), err.Error())
				return true
			}
			if p != nil {
				each(w, name, br, p.Descriptor(), p, d)
				if tw, ok := w.(*trackedWriter); ok {
					return !tw.failed()
				}
				return true
			}
			d.Error(diag.Path(name), fmt.Sprintf("unknown XML root %q: scanparse reads Nessus and nmap scans; run scanparse scanners list or install a pack", format.Root))
			return true
		}
		each(w, name, br, s.Descriptor(), nil, d)
		if tw, ok := w.(*trackedWriter); ok {
			return !tw.failed()
		}
		return true
	case input.JSONL:
		p, err := detectPack(br, format, d)
		if err != nil {
			d.Error(diag.Path(name), err.Error())
			return true
		}
		if p != nil {
			each(w, name, br, p.Descriptor(), p, d)
			if tw, ok := w.(*trackedWriter); ok {
				return !tw.failed()
			}
			return true
		}
		d.Error(diag.Path(name), fmt.Sprintf("this is a JSON Lines stream, not a .nessus scan: %s reads the scan itself", verb))
	case input.Empty:
		d.Error(diag.Path(name), "not a Nessus scan: the input is empty")
	case input.Other:
		p, err := detectPack(br, format, d)
		if err != nil {
			d.Error(diag.Path(name), err.Error())
			return true
		}
		if p != nil {
			each(w, name, br, p.Descriptor(), p, d)
			if tw, ok := w.(*trackedWriter); ok {
				return !tw.failed()
			}
			return true
		}
		hint := ""
		if format.First == 'P' || format.First == 0x1f {
			hint = " (compressed? pipe it through zcat or unzip -p)"
		}
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines"+hint)
	}
	return true
}

// trackedWriter remembers a failed write, so a closed stdout stops reading.
type trackedWriter struct {
	w   io.Writer
	err bool
}

func (t *trackedWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil {
		t.err = true
	}
	return n, err
}

func (t *trackedWriter) failed() bool { return t.err }

// readError renders an I/O error as Rust's io::Error does: the C message
// with its first letter capitalised, then the errno.
func readError(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		msg := errno.Error()
		if msg != "" {
			msg = string(msg[0]-'a'+'A') + msg[1:]
		}
		return fmt.Sprintf("%s (os error %d)", msg, int(errno))
	}
	return err.Error()
}

// detectPack reads the local registry and selects an enabled pack by content.
// It returns nil when no pack matches; detection errors (ambiguity or a
// truncated prefix) are returned to the caller as input problems.
func detectPack(br *bufio.Reader, format input.Format, d *diag.Diag) (*pack.Pack, error) {
	dir, err := pack.StateDir()
	if err != nil {
		return nil, nil
	}
	packs, problems, err := pack.Installed(dir)
	if err != nil {
		return nil, nil
	}
	for _, problem := range problems {
		d.WarningProblem(diag.Path(problem.Path), problem.Message)
	}
	var enabled []*pack.Pack
	for _, p := range packs {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}
	if len(enabled) == 0 {
		return nil, nil
	}
	sniff, err := pack.Observe(br, format.Root)
	if err != nil {
		return nil, err
	}
	match, err := pack.Select(enabled, sniff)
	if err != nil {
		return nil, err
	}
	return match.Pack, nil
}
