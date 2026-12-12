package app

import (
	"bufio"
	"bytes"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/pack"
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
	var scannerID string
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
			m, err := newMixedRun(cmd, "items", scannerID, plain, profileItems)
			if err != nil {
				return err
			}
			m.raw = raw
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
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

// mergeCommand is `scanparse merge`: the later scan wins the whole record.
func mergeCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	var scannerID string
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
			m, err := newMixedRun(cmd, "merge", scannerID, plain, profileResults)
			if err != nil {
				return err
			}
			m.raw = raw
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
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
	return cmd
}

// diffCommand is `scanparse diff <old> <new>`: each Result marked new, fixed,
// present or host-missing.
func diffCommand() *cobra.Command {
	var output bool
	var raw bool
	var plain bool
	var minSeverity string
	var scannerID string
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
			sel, err := chooseScanner("diff", scannerID)
			if err != nil {
				return err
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
			if ok, err := readDiffSide(args[0], stdin, d, sel, raw, cmd.ErrOrStderr(), func(br *bufio.Reader, format input.Format) bool {
				return v.ReadOld(w, args[0], br, format, d)
			}); err != nil {
				return err
			} else if !ok {
				out.problems(d)
				return out.Finish(d)
			}
			if ok, err := readDiffSide(args[1], stdin, d, sel, raw, cmd.ErrOrStderr(), func(br *bufio.Reader, format input.Format) bool {
				return v.ReadNew(w, args[1], br, format, d)
			}); err != nil {
				return err
			} else if !ok {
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
	cmd.Flags().StringVar(&scannerID, "scanner", "", "Read the input as scanner ID, skipping content detection")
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
	sel    *chosenScanner
	raw    bool
	d      *diag.Diag
	out    *output
	closed bool
}

func newMixedRun(cmd *cobra.Command, verb, scannerID string, plain bool, profile tableProfile) (*mixedRun, error) {
	out, err := newOutput(cmd, plain, profile)
	if err != nil {
		return nil, err
	}
	sel, err := chooseScanner(verb, scannerID)
	if err != nil {
		return nil, err
	}
	return &mixedRun{cmd: cmd, verb: verb, sel: sel, d: diag.New(cmd.ErrOrStderr()), out: out}, nil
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
		ok, err := m.readInput(name, br, format, each)
		src.Close()
		if err != nil {
			return err
		}
		if !ok {
			m.closed = true
			break
		}
	}
	return nil
}

// readInput routes one input to a built-in reader, an explicit scanner or
// content detection. A matching local pack is read through its mapping or
// adapter, then handed to the record verb as a stream.
func (m *mixedRun) readInput(name string, br *bufio.Reader, format input.Format, each func(io.Writer, string, *bufio.Reader, input.Format, *diag.Diag) bool) (bool, error) {
	if m.sel != nil {
		return m.readSelected(name, br, format, each)
	}
	if format.Kind == input.XML && format.Scanner != "" {
		return each(m.out.Writer(), name, br, format, m.d), nil
	}
	if format.Kind == input.Empty {
		return each(m.out.Writer(), name, br, format, m.d), nil
	}
	p, err := detectPack(br, format, m.d)
	if err != nil {
		m.d.Error(diag.Path(name), err.Error())
		return true, nil
	}
	if p != nil {
		return m.readPack(name, br, p, each)
	}
	switch format.Kind {
	case input.JSONL:
		return each(m.out.Writer(), name, br, format, m.d), nil
	case input.XML:
		m.d.Error(diag.Path(name), fmt.Sprintf("unknown XML root %q: no built-in or enabled scanner matched; available: %s; run scanparse scanners list or use --scanner <id>", format.Root, scannerCandidates()))
	default:
		hint := ""
		if format.First == 'P' || format.First == 0x1f {
			hint = " (compressed? pipe it through zcat or unzip -p)"
		}
		m.d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines"+hint+"; run scanparse scanners list or use --scanner <id>")
	}
	return true, nil
}

func (m *mixedRun) readSelected(name string, br *bufio.Reader, format input.Format, each func(io.Writer, string, *bufio.Reader, input.Format, *diag.Diag) bool) (bool, error) {
	if format.Kind == input.Empty {
		m.d.Error(diag.Path(name), "the input is empty")
		return true, nil
	}
	if format.Kind == input.JSONL {
		if recordStream(br) {
			return true, cli.Usagef("%s: --scanner does not apply to a JSON Lines record stream", m.verb)
		}
		if m.sel.Pack == nil || m.sel.Pack.Input != "jsonl" {
			return true, cli.Usagef("%s: --scanner %s does not read a JSON Lines stream", m.verb, m.sel.Desc.Name)
		}
	}
	if m.sel.Pack != nil {
		return m.readPack(name, br, m.sel.Pack, each)
	}
	if format.Kind == input.XML {
		format.Scanner = m.sel.Desc.Name
	}
	return each(m.out.Writer(), name, br, format, m.d), nil
}

func (m *mixedRun) readPack(name string, br *bufio.Reader, p *pack.Pack, each func(io.Writer, string, *bufio.Reader, input.Format, *diag.Diag) bool) (bool, error) {
	if m.raw {
		m.d.Error(diag.Path(name), p.ID+" has no lossless record kind; --raw is for Nessus scans")
		return true, nil
	}
	var buf bytes.Buffer
	if p.Adapter != nil {
		run := p.RunAdapter(&buf, name, br, nil, m.d, m.cmd.ErrOrStderr())
		if run.Code == cli.ExitUnavailable {
			return false, cli.Exit(cli.ExitUnavailable, nil)
		}
	} else {
		p.EmitStream(&buf, name, br, m.d)
	}
	return each(m.out.Writer(), name, bufio.NewReader(&buf), input.Format{Kind: input.JSONL}, m.d), nil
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
// stdin. It returns false when that side could not be read to the end, and an
// error when a usage or adapter-unavailable outcome must end the command.
func readDiffSide(name string, stdin io.Reader, d *diag.Diag, sel *chosenScanner, raw bool, stderr io.Writer, read func(*bufio.Reader, input.Format) bool) (bool, error) {
	src, err := input.Open(name, stdin)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return false, nil
	}
	defer src.Close()
	br := bufio.NewReaderSize(src, 64<<10)
	format, err := input.Sniff(br)
	if err != nil {
		d.Error(diag.Path(name), "can't read: "+readError(err))
		return false, nil
	}
	if sel != nil {
		return readSideSelected(name, br, format, d, sel, raw, stderr, read)
	}
	if format.Kind == input.XML && format.Scanner != "" {
		return read(br, format), nil
	}
	if format.Kind == input.Empty {
		return read(br, format), nil
	}
	p, err := detectPack(br, format, d)
	if err != nil {
		d.Error(diag.Path(name), err.Error())
		return false, nil
	}
	if p != nil {
		return readSidePack(name, br, p, d, raw, stderr, read)
	}
	switch format.Kind {
	case input.JSONL:
		return read(br, format), nil
	case input.XML:
		d.Error(diag.Path(name), fmt.Sprintf("unknown XML root %q: no built-in or enabled scanner matched; available: %s; run scanparse scanners list or use --scanner <id>", format.Root, scannerCandidates()))
	default:
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines; run scanparse scanners list or use --scanner <id>")
	}
	return false, nil
}

func readSideSelected(name string, br *bufio.Reader, format input.Format, d *diag.Diag, sel *chosenScanner, raw bool, stderr io.Writer, read func(*bufio.Reader, input.Format) bool) (bool, error) {
	if format.Kind == input.Empty {
		d.Error(diag.Path(name), "the input is empty")
		return false, nil
	}
	if format.Kind == input.JSONL {
		if recordStream(br) {
			return false, cli.Usagef("diff: --scanner does not apply to a JSON Lines record stream")
		}
		if sel.Pack == nil || sel.Pack.Input != "jsonl" {
			return false, cli.Usagef("diff: --scanner %s does not read a JSON Lines stream", sel.Desc.Name)
		}
	}
	if sel.Pack != nil {
		return readSidePack(name, br, sel.Pack, d, raw, stderr, read)
	}
	if format.Kind == input.XML {
		format.Scanner = sel.Desc.Name
	}
	return read(br, format), nil
}

func readSidePack(name string, br *bufio.Reader, p *pack.Pack, d *diag.Diag, raw bool, stderr io.Writer, read func(*bufio.Reader, input.Format) bool) (bool, error) {
	if raw {
		d.Error(diag.Path(name), p.ID+" has no lossless record kind; --raw is for Nessus scans")
		return false, nil
	}
	var buf bytes.Buffer
	if p.Adapter != nil {
		run := p.RunAdapter(&buf, name, br, nil, d, stderr)
		if run.Code == cli.ExitUnavailable {
			return false, cli.Exit(cli.ExitUnavailable, nil)
		}
	} else {
		p.EmitStream(&buf, name, br, d)
	}
	return read(bufio.NewReader(&buf), input.Format{Kind: input.JSONL}), nil
}
