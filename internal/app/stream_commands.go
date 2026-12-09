package app

import (
	"bufio"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/nessie/internal/diag"
	"github.com/astr4liteEx/nessie/internal/input"
	"github.com/astr4liteEx/nessie/internal/nessus"
	"github.com/astr4liteEx/nessie/internal/record"
	"github.com/astr4liteEx/nessie/internal/stream"
	"github.com/astr4liteEx/nessie/internal/verbs"
)

// itemsCommand is `nessie items`: Results grouped by Nessus plugin.
func itemsCommand() *cobra.Command {
	var output bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "items [<scan.nessus|results.jsonl>...]",
		Short:       "Group Results by Nessus plugin",
		Example:     "nessie items [--output] [--min-severity S] [<scan.nessus>... | -]",
		Annotations: streamAnnotations(ckrecord.RoleSource + "," + ckrecord.RoleFilter),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "items", output, minSeverity)
			if err != nil {
				return err
			}
			v := verbs.NewItems(opts)
			m := newMixedRun(cmd, "items")
			if err := m.read(args, v.Read); err != nil {
				return err
			}
			return m.finish(func(w io.Writer, d *diag.Diag) bool { return v.Write(w, d) })
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	return cmd
}

// mergeCommand is `nessie merge`: the later scan wins the whole record.
func mergeCommand() *cobra.Command {
	var output bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "merge [<scan.nessus|results.jsonl>...]",
		Short:       "Merge scans or Result streams; the later input wins",
		Example:     "nessie merge [--output] [--min-severity S] [<scan.nessus|results.jsonl>... | -]",
		Annotations: streamAnnotations(ckrecord.RoleSource + "," + ckrecord.RoleFilter),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "merge", output, minSeverity)
			if err != nil {
				return err
			}
			v := verbs.NewMerge(opts)
			m := newMixedRun(cmd, "merge")
			if err := m.read(args, v.Read); err != nil {
				return err
			}
			return m.finish(func(w io.Writer, _ *diag.Diag) bool { return v.Write(w) })
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	return cmd
}

// diffCommand is `nessie diff <old> <new>`: each Result marked new, fixed,
// present or host-missing.
func diffCommand() *cobra.Command {
	var output bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "diff <old> <new>",
		Short:       "Compare two scans: new, fixed, present and host-missing Results",
		Example:     "nessie diff [--output] [--min-severity S] <old> <new>",
		Annotations: streamAnnotations(ckrecord.RoleSource),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "diff", output, minSeverity)
			if err != nil {
				return err
			}
			if len(args) != 2 {
				return cli.Usagef("diff: give two inputs: <old> <new>")
			}
			if args[0] == "-" && args[1] == "-" {
				return cli.Usagef("diff: stdin can be read once: give - at most once")
			}
			v := verbs.NewDiff(opts)
			d := diag.New(cmd.ErrOrStderr())
			out, bw := newOutput(cmd)
			stdin := cmd.InOrStdin()
			closed := false

			oldBR, oldFormat, oldClose, err := openSide(args[0], stdin)
			if err != nil {
				d.Error(diag.Path(args[0]), "can't read: "+readError(err))
			} else {
				defer oldClose.Close()
				if oldFormat.Kind == input.Other {
					d.Error(diag.Path(args[0]), "neither a .nessus scan nor JSON Lines")
				} else if !v.ReadOld(out, args[0], oldBR, oldFormat, d) {
					closed = true
				}
			}
			if d.Failed() || closed {
				return finishProblems(out, bw, d)
			}

			newBR, newFormat, newClose, err := openSide(args[1], stdin)
			if err != nil {
				d.Error(diag.Path(args[1]), "can't read: "+readError(err))
			} else {
				defer newClose.Close()
				if newFormat.Kind == input.Other {
					d.Error(diag.Path(args[1]), "neither a .nessus scan nor JSON Lines")
				} else if !v.ReadNew(out, args[1], newBR, newFormat, d) {
					closed = true
				}
			}
			if d.Failed() || closed {
				return finishProblems(out, bw, d)
			}
			v.Finish(out)
			return finishProblems(out, bw, d)
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	return cmd
}

// streamOptions reads the shared --output and --min-severity flags.
func streamOptions(cmd *cobra.Command, verb string, output bool, minSeverity string) (stream.Options, error) {
	opts := stream.Options{Output: output}
	if cmd.Flags().Changed("min-severity") {
		sev, ok := nessus.ParseSeverity(minSeverity)
		if !ok {
			return opts, cli.Usagef("%s: --min-severity %q is not 0-4 or info, low, medium, high, critical", verb, minSeverity)
		}
		opts.MinSeverity = &sev
	}
	return opts, nil
}

// streamAnnotations are the pipeline metadata the record verbs advertise.
func streamAnnotations(roles string) map[string]string {
	return map[string]string{
		cli.InputAnnotation:  "xml/nessus",
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  roles,
	}
}

// mixedRun reads inputs for the verbs that take scans or Result streams:
// every named input, or stdin when none is named.
type mixedRun struct {
	cmd    *cobra.Command
	verb   string
	d      *diag.Diag
	out    *trackedWriter
	bw     *bufio.Writer
	closed bool
}

func newMixedRun(cmd *cobra.Command, verb string) *mixedRun {
	out, bw := newOutput(cmd)
	return &mixedRun{cmd: cmd, verb: verb, d: diag.New(cmd.ErrOrStderr()), out: out, bw: bw}
}

// read reads each input in order with each. A usage error is returned; input
// errors are reported and the next input is tried.
func (m *mixedRun) read(args []string, each func(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool) error {
	names, err := input.Names(args, cli.IsTerminal(m.cmd.InOrStdin()))
	if err != nil {
		return cli.Usagef("%s: %v", m.verb, err)
	}
	for _, name := range names {
		if m.out.failed() {
			m.closed = true
			break
		}
		src, err := input.Open(name, m.cmd.InOrStdin())
		if err != nil {
			m.d.Error(diag.Path(name), "can't read: "+readError(err))
			continue
		}
		br := bufio.NewReaderSize(src, 64<<10)
		format, err := input.Sniff(br)
		if err != nil {
			m.d.Error(diag.Path(name), "can't read: "+readError(err))
			src.Close()
			continue
		}
		if format.Kind == input.Other {
			hint := ""
			if format.First == 'P' || format.First == 0x1f {
				hint = " (compressed? pipe it through zcat or unzip -p)"
			}
			m.d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines"+hint)
			src.Close()
			continue
		}
		ok := each(m.out, name, br, format, m.d)
		src.Close()
		if !ok {
			m.closed = true
			break
		}
	}
	return nil
}

// finish emits the verb's kept records, then the problems and the exit.
func (m *mixedRun) finish(emit func(w io.Writer, d *diag.Diag) bool) error {
	if !m.closed && !m.out.failed() {
		if emit != nil {
			emit(m.out, m.d)
		}
	}
	return finishProblems(m.out, m.bw, m.d)
}

// finishProblems queues the problem records after the good output and returns
// the command's error.
func finishProblems(out *trackedWriter, bw *bufio.Writer, d *diag.Diag) error {
	for _, p := range d.Problems() {
		bw.Write(record.AppendProblem(nil, p))
		bw.WriteByte('\n')
	}
	return finish(out, bw, d)
}

// openSide opens one side of a diff: a file, or the shared stdin.
func openSide(name string, stdin io.Reader) (*bufio.Reader, input.Format, io.Closer, error) {
	src, err := input.Open(name, stdin)
	if err != nil {
		return nil, input.Format{}, nil, err
	}
	br := bufio.NewReaderSize(src, 64<<10)
	format, err := input.Sniff(br)
	if err != nil {
		src.Close()
		return nil, input.Format{}, nil, err
	}
	return br, format, src, nil
}
