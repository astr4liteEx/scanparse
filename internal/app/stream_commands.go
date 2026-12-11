package app

import (
	"bufio"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/scanner"
	"github.com/astr4liteEx/scanparse/internal/stream"
	"github.com/astr4liteEx/scanparse/internal/verbs"
)

// itemsCommand is `scanparse items`: Results grouped by Nessus plugin.
func itemsCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "items [<scan.nessus|results.jsonl>...]",
		Short:       "Group observations by scanner and check_id",
		Example:     "scanparse items [--raw] [--output] [--min-severity S] [<scan.nessus>... | -]",
		Annotations: streamAnnotations(ckrecord.RoleSource + "," + ckrecord.RoleFilter),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "items", output, minSeverity)
			if err != nil {
				return err
			}
			opts.Raw = raw
			if plain && raw {
				return cli.Usagef("items: --plain cannot be used with --raw: an Item groups many targets")
			}
			v := verbs.NewItems(opts, raw)
			m, err := newMixedRun(cmd, "items", plain, profileItems)
			if err != nil {
				return err
			}
			if err := m.read(args, v.Read); err != nil {
				return err
			}
			return m.finish(func(w io.Writer, d *diag.Diag) bool { return v.Write(w, d) })
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Read and write lossless nessus-result records")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	addPlainFlag(cmd, &plain)
	return cmd
}

// mergeCommand is `scanparse merge`: the later scan wins the whole record.
func mergeCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "merge [<scan.nessus|results.jsonl>...]",
		Short:       "Merge scans or observation streams; the later input wins",
		Example:     "scanparse merge [--raw] [--output] [--plain] [--min-severity S] [<scan.nessus|results.jsonl>... | -]",
		Annotations: streamAnnotations(ckrecord.RoleSource + "," + ckrecord.RoleFilter),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "merge", output, minSeverity)
			if err != nil {
				return err
			}
			opts.Raw = raw
			v := verbs.NewMerge(opts, raw)
			m, err := newMixedRun(cmd, "merge", plain, profileResults)
			if err != nil {
				return err
			}
			if err := m.read(args, v.Read); err != nil {
				return err
			}
			return m.finish(func(w io.Writer, d *diag.Diag) bool { return v.Write(w, d) })
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Read and write lossless nessus-result records")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	addPlainFlag(cmd, &plain)
	return cmd
}

// diffCommand is `scanparse diff <old> <new>`: each Result marked new, fixed,
// present or host-missing.
func diffCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	cmd := &cobra.Command{
		Use:         "diff <old> <new>",
		Short:       "Compare two scans: new, fixed, present and host-missing results",
		Example:     "scanparse diff [--raw] [--output] [--plain] [--min-severity S] <old> <new>",
		Annotations: streamAnnotations(ckrecord.RoleSource),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := streamOptions(cmd, "diff", output, minSeverity)
			if err != nil {
				return err
			}
			opts.Raw = raw
			if len(args) != 2 {
				return cli.Usagef("diff: give two inputs: <old> <new>")
			}
			if args[0] == "-" && args[1] == "-" {
				return cli.Usagef("diff: stdin can be read once: give - at most once")
			}
			v := verbs.NewDiff(opts, raw)
			d := diag.New(cmd.ErrOrStderr())
			out, err := newOutput(cmd, plain, profileDiff)
			if err != nil {
				return err
			}
			w := out.Writer()
			stdin := cmd.InOrStdin()

			// Problems reported while reading one side do not stop the
			// other, as in Rust; only a broken-off input or a closed output
			// does.
			if !readDiffSide(args[0], stdin, d, func(br *bufio.Reader, format input.Format) bool {
				return v.ReadOld(w, args[0], br, format, d)
			}) {
				out.problems(d)
				return out.Finish(d)
			}
			if !readDiffSide(args[1], stdin, d, func(br *bufio.Reader, format input.Format) bool {
				return v.ReadNew(w, args[1], br, format, d)
			}) {
				out.problems(d)
				return out.Finish(d)
			}
			v.Finish(w, d)
			out.problems(d)
			return out.Finish(d)
		},
	}
	cmd.Flags().BoolVar(&output, "output", false, "Include each Result's plugin_output (evidence)")
	cmd.Flags().BoolVar(&raw, "raw", false, "Read and write lossless nessus-result records")
	cmd.Flags().StringVar(&minSeverity, "min-severity", "",
		"Drop Results below severity S while parsing: info, low, medium, high, critical (or 0-4)")
	addPlainFlag(cmd, &plain)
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

// streamAnnotations are the pipeline metadata the record verbs advertise:
// they read every scanner's XML or a records stream.
func streamAnnotations(roles string) map[string]string {
	return map[string]string{
		cli.InputAnnotation:  scanner.Inputs(scanner.Streamable()),
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  roles,
		cli.ReadsAnnotation:  "nessus-result,observation",
		cli.EmitsAnnotation:  "observation,nessus-result",
	}
}

// mixedRun reads inputs for the verbs that take scans or Result streams:
// every named input, or stdin when none is named.
type mixedRun struct {
	cmd    *cobra.Command
	verb   string
	d      *diag.Diag
	out    *output
	closed bool
}

func newMixedRun(cmd *cobra.Command, verb string, plain bool, profile tableProfile) (*mixedRun, error) {
	out, err := newOutput(cmd, plain, profile)
	if err != nil {
		return nil, err
	}
	return &mixedRun{cmd: cmd, verb: verb, d: diag.New(cmd.ErrOrStderr()), out: out}, nil
}

// read reads each input in order with each. A usage error is returned; input
// errors are reported and the next input is tried.
func (m *mixedRun) read(args []string, each func(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool) error {
	names, err := input.Names(args, cli.IsTerminal(m.cmd.InOrStdin()))
	if err != nil {
		return cli.Usagef("%s: %v", m.verb, err)
	}
	for _, name := range names {
		if m.out.tw.failed() {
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
		ok := each(m.out.Writer(), name, br, format, m.d)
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
	if !m.closed && !m.out.tw.failed() {
		if emit != nil {
			emit(m.out.Writer(), m.d)
		}
	}
	m.out.problems(m.d)
	return m.out.Finish(m.d)
}

// readDiffSide opens and reads one side of a diff: a file, or the shared
// stdin. It returns false when that side could not be read to the end.
func readDiffSide(name string, stdin io.Reader, d *diag.Diag, read func(*bufio.Reader, input.Format) bool) bool {
	src, err := input.Open(name, stdin)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return false
	}
	defer src.Close()
	br := bufio.NewReaderSize(src, 64<<10)
	format, err := input.Sniff(br)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return false
	}
	if format.Kind == input.Other {
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines")
		return false
	}
	return read(br, format)
}
