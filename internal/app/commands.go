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
type source func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, p *pack.Pack, d *diag.Diag) error

// resultsCommand is `scanparse results`: one observation per Nessus Result or
// nmap NSE script, or one lossless nessus-result per ReportItem with --raw.
func resultsCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	var scannerID string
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
			return runSources(cmd, args, "results", scannerID, profileResults, plain, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, p *pack.Pack, d *diag.Diag) error {
				if p != nil {
					if raw {
						d.Error(diag.Path(path), string(p.ID)+" has no lossless record kind; --raw is for Nessus scans")
						return nil
					}
					if p.Adapter != nil {
						if !p.Capabilities.Stream {
							d.Error(diag.Path(path), string(p.ID)+" has no stream adapter")
							return nil
						}
						run := p.RunAdapter(w, path, src, map[string]bool{"observation": true}, d, cmd.ErrOrStderr())
						return adapterError(run)
					}
					p.EmitStream(w, path, src, d)
					return nil
				}
				if !desc.Stream {
					d.Error(diag.Path(path), "results does not read "+string(desc.Name)+" scans")
					return nil
				}
				if desc.Name == scanner.Nmap {
					if raw {
						d.Error(diag.Path(path), "nmap scans have no lossless record kind; --raw is for Nessus scans")
						return nil
					}
					writeNmapResults(w, path, src, output, opts.MinSeverity, d)
					return nil
				}
				if !desc.HasLossless("nessus-result") {
					d.Error(diag.Path(path), string(desc.Name)+" has no result records")
					return nil
				}
				verbs.Results(w, path, src, opts, d, raw)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Emit the lossless nessus-result records instead of observations")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	addPlainFlag(cmd, &plain)
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

// hostsCommand is `scanparse hosts`: one nessus-host per ReportHost.
func hostsCommand() *cobra.Command {
	var plain bool
	var scannerID string
	cmd := &cobra.Command{
		Use:         "hosts [<scan.nessus>...]",
		Short:       "Emit one record per Host, with every HostProperties tag",
		Example:     "scanparse hosts [--plain] <scan.nessus>... | -",
		Annotations: losslessAnnotations("nessus-host"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "hosts", scannerID, profileHosts, plain, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, _ *pack.Pack, d *diag.Diag) error {
				if !desc.HasLossless("nessus-host") {
					d.Error(diag.Path(path), string(desc.Name)+" has no nessus-host records; use `scanparse assets` for shared hosts")
					return nil
				}
				verbs.Hosts(w, path, src, d)
				return nil
			})
		},
	}
	addPlainFlag(cmd, &plain)
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

// scanCommand is `scanparse scan`: one nessus-scan summary per file.
func scanCommand() *cobra.Command {
	var scannerID string
	cmd := &cobra.Command{
		Use:         "scan [<scan.nessus>...]",
		Short:       "Summarise each scan: names, server preferences, counts and scanner version",
		Example:     "scanparse scan <scan.nessus>... | -",
		Annotations: losslessAnnotations("nessus-scan"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "scan", scannerID, profileScan, false, func(w io.Writer, path string, src io.Reader, desc scanner.Descriptor, _ *pack.Pack, d *diag.Diag) error {
				if !desc.HasLossless("nessus-scan") {
					d.Error(diag.Path(path), string(desc.Name)+" has no scan-summary record kind; read its hosts and services with `scanparse assets`")
					return nil
				}
				verbs.Scan(w, path, src, d)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

// runSources reads every named scan, or stdin when none is named. Problems
// go to stderr as they happen and to stdout after every good record, as the
// Rust version does.
func runSources(cmd *cobra.Command, args []string, verb, scannerID string, profile tableProfile, plain bool, each source) error {
	sel, err := chooseScanner(verb, scannerID)
	if err != nil {
		return err
	}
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
	var fatal error
	for _, name := range names {
		keep, err := eachScanInput(w, name, cmd.InOrStdin(), verb, sel, each, d)
		if err != nil {
			fatal = err
			break
		}
		if !keep {
			break
		}
	}
	out.problems(d)
	if fatal != nil {
		_ = out.Finish(d)
		return fatal
	}
	return out.Finish(d)
}

// adapterError turns an adapter failure into scanparse's unavailable exit.
func adapterError(run pack.AdapterRun) error {
	if run.Code == cli.ExitUnavailable {
		return cli.Exit(cli.ExitUnavailable, nil)
	}
	return nil
}

// eachScanInput opens one input, refuses what a scan-only verb can't read,
// and runs the verb on a scan. It returns false when the output closed.
func eachScanInput(w io.Writer, name string, stdin io.Reader, verb string, sel *chosenScanner, each source, d *diag.Diag) (bool, error) {
	src, err := input.Open(name, stdin)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return true, nil
	}
	defer src.Close()
	br := bufio.NewReaderSize(src, 2<<20)
	format, err := input.Sniff(br)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return true, nil
	}
	if sel != nil {
		return runSelected(w, name, br, format, verb, sel, each, d)
	}
	switch format.Kind {
	case input.XML:
		s, ok := scanner.Lookup(format.Scanner)
		if !ok {
			p, err := detectPack(br, format, d)
			if err != nil {
				d.Error(diag.Path(name), err.Error())
				return true, nil
			}
			if p != nil {
				if err := each(w, name, br, p.Descriptor(), p, d); err != nil {
					return false, err
				}
				if tw, ok := w.(*trackedWriter); ok {
					return !tw.failed(), nil
				}
				return true, nil
			}
			d.Error(diag.Path(name), fmt.Sprintf("unknown XML root %q: no built-in or enabled scanner matched; available: %s; run scanparse scanners list or use --scanner <id>", format.Root, scannerCandidates()))
			return true, nil
		}
		if err := each(w, name, br, s.Descriptor(), nil, d); err != nil {
			return false, err
		}
		if tw, ok := w.(*trackedWriter); ok {
			return !tw.failed(), nil
		}
		return true, nil
	case input.JSONL:
		p, err := detectPack(br, format, d)
		if err != nil {
			d.Error(diag.Path(name), err.Error())
			return true, nil
		}
		if p != nil {
			if err := each(w, name, br, p.Descriptor(), p, d); err != nil {
				return false, err
			}
			if tw, ok := w.(*trackedWriter); ok {
				return !tw.failed(), nil
			}
			return true, nil
		}
		d.Error(diag.Path(name), fmt.Sprintf("this is a JSON Lines stream, not a .nessus scan: %s reads the scan itself; install an enabled pack or use --scanner <id>", verb))
	case input.Empty:
		d.Error(diag.Path(name), "not a Nessus scan: the input is empty")
	case input.Other:
		p, err := detectPack(br, format, d)
		if err != nil {
			d.Error(diag.Path(name), err.Error())
			return true, nil
		}
		if p != nil {
			if err := each(w, name, br, p.Descriptor(), p, d); err != nil {
				return false, err
			}
			if tw, ok := w.(*trackedWriter); ok {
				return !tw.failed(), nil
			}
			return true, nil
		}
		hint := ""
		if format.First == 'P' || format.First == 0x1f {
			hint = " (compressed? pipe it through zcat or unzip -p)"
		}
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines"+hint+"; run scanparse scanners list or use --scanner <id>")
	}
	return true, nil
}

// runSelected reads one input with --scanner. Detection is skipped: the
// chosen parser owns the bytes. A record stream is refused because --scanner
// applies only to a scan.
func runSelected(w io.Writer, name string, br *bufio.Reader, format input.Format, verb string, sel *chosenScanner, each source, d *diag.Diag) (bool, error) {
	if format.Kind == input.Empty {
		d.Error(diag.Path(name), "the input is empty")
		return true, nil
	}
	if format.Kind == input.JSONL {
		if recordStream(br) {
			return true, cli.Usagef("%s: --scanner does not apply to a JSON Lines record stream", verb)
		}
		if sel.Pack == nil || sel.Pack.Input != "jsonl" {
			return true, cli.Usagef("%s: --scanner %s does not read a JSON Lines stream", verb, sel.Desc.Name)
		}
	}
	if err := each(w, name, br, sel.Desc, sel.Pack, d); err != nil {
		return false, err
	}
	if tw, ok := w.(*trackedWriter); ok {
		return !tw.failed(), nil
	}
	return true, nil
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
	var enabled, disabled []*pack.Pack
	for _, p := range packs {
		if p.Enabled {
			enabled = append(enabled, p)
		} else {
			disabled = append(disabled, p)
		}
	}
	if len(enabled) == 0 && len(disabled) == 0 {
		return nil, nil
	}
	sniff, err := pack.Observe(br, format.Root)
	if err != nil {
		return nil, err
	}
	if len(enabled) > 0 {
		match, err := pack.Select(enabled, sniff)
		if err != nil {
			return nil, err
		}
		if match.Pack != nil {
			return match.Pack, nil
		}
	}
	if len(disabled) > 0 {
		match, err := pack.Select(disabled, sniff)
		if err != nil {
			return nil, err
		}
		if match.Pack != nil {
			return nil, fmt.Errorf("scanner %q is installed but disabled; run scanparse scanners enable %s", match.Pack.ID, match.Pack.ID)
		}
	}
	return nil, nil
}
