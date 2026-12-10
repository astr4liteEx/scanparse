package app

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"
	"github.com/astr4liteEx/chainkit/term"
)

// tableCommand is `scanparse table`: a filter that draws records piped to it as
// tables on a terminal and passes them on unchanged elsewhere (T1.7, P2.2).
func tableCommand() *cobra.Command {
	return &cobra.Command{
		Use:         "table",
		Short:       "Draw records from stdin as tables on a terminal, and pass them on unchanged elsewhere",
		Example:     "scanparse items scan.nessus | scanparse table",
		Args:        cobra.NoArgs,
		Annotations: tableAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			tables := stdoutIsTerminal(cmd.OutOrStdout()) && !jsonFlag(cmd)
			return runTable(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(),
				term.DetectOS(cmd.OutOrStdout()), tables)
		},
	}
}

func tableAnnotations() map[string]string {
	return map[string]string{
		cli.InputAnnotation:  "records",
		cli.OutputAnnotation: "records",
		cli.RolesAnnotation:  ckrecord.RoleFilter,
		cli.EmitsAnnotation:  "problem",
	}
}

// runTable reads JSON Lines as a filter: every good record passes through
// byte for byte, a malformed line is an input problem, and upstream
// problems are passed on. A terminal queues tables instead (T1.7).
func runTable(r io.Reader, stdout, stderr io.Writer, style term.Style, tables bool) error {
	if !tables {
		return runTableRecords(r, stdout, stderr, style)
	}
	var failed bool
	var problems []ckrecord.Problem
	var kept []ckrecord.Rec
	for rec, err := range ckrecord.Records(r) {
		var le *ckrecord.LineError
		switch {
		case errors.As(err, &le):
			failed = true
			problems = append(problems, inputProblem(le))
		case err != nil:
			return cli.Exit(cli.ExitUnavailable, err)
		default:
			kept = append(kept, rec)
		}
	}
	out := tableOutput(stdout, stderr, style, true, hasDiff(kept))
	for _, rec := range kept {
		if err := out.WriteRecord(rec); err != nil {
			return cli.Exit(cli.ExitUnavailable, err)
		}
	}
	for _, p := range problems {
		if err := out.Problem(p); err != nil {
			return cli.Exit(cli.ExitUnavailable, err)
		}
	}
	if err := out.Flush(); err != nil {
		return cli.Exit(cli.ExitUnavailable, err)
	}
	if failed {
		return cli.ErrProblems
	}
	return nil
}

// runTableRecords is the pipe form: records in, the same records out, with
// malformed lines reported after the good ones.
func runTableRecords(r io.Reader, stdout, stderr io.Writer, style term.Style) error {
	out := tableOutput(stdout, stderr, style, false, false)
	var failed bool
	var problems []ckrecord.Problem
	for rec, err := range ckrecord.Records(r) {
		var le *ckrecord.LineError
		switch {
		case errors.As(err, &le):
			failed = true
			problems = append(problems, inputProblem(le))
		case err != nil:
			return cli.Exit(cli.ExitUnavailable, err)
		default:
			if err := out.WriteRecord(rec); err != nil {
				return cli.Exit(cli.ExitUnavailable, err)
			}
		}
	}
	for _, p := range problems {
		if err := out.Problem(p); err != nil {
			return cli.Exit(cli.ExitUnavailable, err)
		}
	}
	if err := out.Flush(); err != nil {
		return cli.Exit(cli.ExitUnavailable, err)
	}
	if failed {
		return cli.ErrProblems
	}
	return nil
}

// tableOutput is the table command's renderer: records off a terminal and
// tables on one, with problems kept off stdout there.
func tableOutput(stdout, stderr io.Writer, style term.Style, tables, diff bool) *term.Output {
	return term.NewOutput(stdout, stderr, style, term.Options{
		Tables: tables,
		Kinds:  profileAll.kinds(diff),
		Tool:   "scanparse",
	})
}

func inputProblem(le *ckrecord.LineError) ckrecord.Problem {
	return ckrecord.Problem{
		Path:    "-",
		Line:    le.Line,
		Rule:    "input",
		Level:   ckrecord.Error,
		Message: le.Err.Error(),
	}
}

// hasDiff checks whether any result in the queued input carries a diff
// member, so the table shows the state columns.
func hasDiff(recs []ckrecord.Rec) bool {
	for _, rec := range recs {
		if rec.Kind != "nessus-result" && rec.Kind != "observation" {
			continue
		}
		var head struct {
			Diff any `json:"diff"`
		}
		if err := json.Unmarshal(rec.Raw, &head); err == nil && head.Diff != nil {
			return true
		}
	}
	return false
}
