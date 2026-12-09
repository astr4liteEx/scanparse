package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"

	"github.com/astr4liteEx/nessie/internal/diag"
	"github.com/astr4liteEx/nessie/internal/input"
	"github.com/astr4liteEx/nessie/internal/nessus"
	"github.com/astr4liteEx/nessie/internal/record"
	"github.com/astr4liteEx/nessie/internal/verbs"
)

// source writes the records of one scan.
type source func(w io.Writer, path string, src io.Reader, d *diag.Diag)

// resultsCommand is `nessie results`: one nessus-result per ReportItem.
func resultsCommand() *cobra.Command {
	var output bool
	var raw bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "results [<scan.nessus>...]",
		Short:       "Emit one observation per Result, or a lossless nessus-result with --raw",
		Example:     "nessie results [--raw] [--output] [--min-severity S] <scan.nessus>... | -",
		Annotations: sourceAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := nessus.Options{Output: output}
			if minSeverity != "" {
				sev, ok := nessus.ParseSeverity(minSeverity)
				if !ok {
					return cli.Usagef("results: --min-severity %q is not 0-4 or info, low, medium, high, critical", minSeverity)
				}
				opts.MinSeverity = &sev
			}
			return runSources(cmd, args, "results", func(w io.Writer, path string, src io.Reader, d *diag.Diag) {
				verbs.Results(w, path, src, opts, d, raw)
			})
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Emit the lossless nessus-result records instead of observations")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	return cmd
}

// hostsCommand is `nessie hosts`: one nessus-host per ReportHost.
func hostsCommand() *cobra.Command {
	return &cobra.Command{
		Use:         "hosts [<scan.nessus>...]",
		Short:       "Emit one record per Host, with every HostProperties tag",
		Example:     "nessie hosts <scan.nessus>... | -",
		Annotations: sourceAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "hosts", func(w io.Writer, path string, src io.Reader, d *diag.Diag) {
				verbs.Hosts(w, path, src, d)
			})
		},
	}
}

// scanCommand is `nessie scan`: one nessus-scan summary per file.
func scanCommand() *cobra.Command {
	return &cobra.Command{
		Use:         "scan [<scan.nessus>...]",
		Short:       "Summarise each scan: names, server preferences, counts and scanner version",
		Example:     "nessie scan <scan.nessus>... | -",
		Annotations: sourceAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSources(cmd, args, "scan", func(w io.Writer, path string, src io.Reader, d *diag.Diag) {
				verbs.Scan(w, path, src, d)
			})
		},
	}
}

// runSources reads every named scan, or stdin when none is named. Problems
// go to stderr as they happen and to stdout after every good record, as the
// Rust version does.
func runSources(cmd *cobra.Command, args []string, verb string, each source) error {
	names, err := input.Names(args, cli.IsTerminal(cmd.InOrStdin()))
	if err != nil {
		return cli.Usagef("%s: %v", verb, err)
	}
	d := diag.New(cmd.ErrOrStderr())
	out, bw := newOutput(cmd)
	for _, name := range names {
		if !eachScanInput(out, name, cmd.InOrStdin(), verb, each, d) {
			break
		}
	}
	for _, p := range d.Problems() {
		bw.Write(record.AppendProblem(nil, p))
		bw.WriteByte('\n')
	}
	return finish(out, bw, d)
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
	br := bufio.NewReaderSize(src, 64<<10)
	format, err := input.Sniff(br)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return true
	}
	switch format.Kind {
	case input.XML:
		each(w, name, br, d)
		if tw, ok := w.(*trackedWriter); ok {
			return !tw.failed()
		}
		return true
	case input.JSONL:
		d.Error(diag.Path(name), fmt.Sprintf("this is a JSON Lines stream, not a .nessus scan: %s reads the scan itself", verb))
	case input.Empty:
		d.Error(diag.Path(name), "not a Nessus scan: the input is empty")
	case input.Other:
		hint := ""
		if format.First == 'P' || format.First == 0x1f {
			hint = " (compressed? pipe it through zcat or unzip -p)"
		}
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines"+hint)
	}
	return true
}

// newOutput wraps the command's stdout and returns the tracked writer and its
// buffer, so problem records can follow the good ones in one flush.
func newOutput(cmd *cobra.Command) (*trackedWriter, *bufio.Writer) {
	bw := bufio.NewWriterSize(cmd.OutOrStdout(), 64<<10)
	return &trackedWriter{w: bw}, bw
}

// finish flushes and turns a failed write or a reported problem into the
// command's exit.
func finish(out *trackedWriter, bw *bufio.Writer, d *diag.Diag) error {
	if err := bw.Flush(); err != nil {
		out.err = true
	}
	if out.failed() || d.Failed() {
		return cli.ErrProblems
	}
	return nil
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
