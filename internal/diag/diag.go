// Package diag reports input messages on stderr and keeps the errors that
// become problem records, following the Rust version.
package diag

import (
	"fmt"
	"io"
	"strings"
)

// Loc is where a message points: every part is optional.
type Loc struct {
	Path   *string
	Line   *uint64
	Column *uint64
}

// Path locates a message at a path only.
func Path(path string) Loc { return Loc{Path: &path} }

// Line locates a message at a path and line.
func Line(path string, line uint64) Loc { return Loc{Path: &path, Line: &line} }

// None locates a message nowhere.
func None() Loc { return Loc{} }

// Problem is a problem record to write after the good records. Level is
// "error" when empty, so existing callers keep their meaning.
type Problem struct {
	Path    string
	Line    *uint64
	Column  *uint64
	Rule    string
	Level   string
	Message string
}

// Diag writes messages and remembers whether an error was reported.
type Diag struct {
	w        io.Writer
	failed   bool
	problems []Problem
}

// New returns a Diag writing its text to w.
func New(w io.Writer) *Diag { return &Diag{w: w} }

// Error reports an error: the run will exit 1.
func (d *Diag) Error(loc Loc, msg string) { d.ErrorRule(loc, "input", msg) }

// ErrorRule reports an error with an explicit problem rule.
func (d *Diag) ErrorRule(loc Loc, rule, msg string) {
	d.failed = true
	msg = strings.ReplaceAll(msg, "\n", " ")
	d.emit(loc, "", msg)
	path := "."
	if loc.Path != nil {
		path = *loc.Path
	}
	p := Problem{Path: path, Rule: rule, Message: msg}
	if loc.Line != nil {
		line := *loc.Line
		p.Line = &line
		if loc.Column != nil {
			column := *loc.Column
			p.Column = &column
		}
	}
	d.problems = append(d.problems, p)
}

// Warning reports a warning without changing the exit code.
func (d *Diag) Warning(loc Loc, msg string) { d.emit(loc, "warning: ", msg) }

// WarningProblem reports a warning and queues its problem record, without
// changing the exit code.
func (d *Diag) WarningProblem(loc Loc, msg string) {
	d.WarningProblemRule(loc, "", msg)
}

// WarningProblemRule is WarningProblem with an explicit problem rule.
func (d *Diag) WarningProblemRule(loc Loc, rule, msg string) {
	d.emit(loc, "warning: ", msg)
	msg = strings.ReplaceAll(msg, "\n", " ")
	path := "."
	if loc.Path != nil {
		path = *loc.Path
	}
	p := Problem{Path: path, Rule: rule, Level: "warning", Message: msg}
	if loc.Line != nil {
		line := *loc.Line
		p.Line = &line
		if loc.Column != nil {
			column := *loc.Column
			p.Column = &column
		}
	}
	d.problems = append(d.problems, p)
}

// MarkFailed makes the command exit 1 without adding a problem record of its
// own. It is used when a child process reported input problems by exit code.
func (d *Diag) MarkFailed() { d.failed = true }

// Failed reports whether any error has been reported.
func (d *Diag) Failed() bool { return d.failed }

// Problems returns the queued error records. Callers must not modify it.
func (d *Diag) Problems() []Problem { return d.problems }

func (d *Diag) emit(loc Loc, level, msg string) {
	var b strings.Builder
	b.WriteString("scanparse: ")
	if loc.Path != nil {
		b.WriteString(*loc.Path)
		if loc.Line != nil {
			b.WriteString(":")
			b.WriteString(fmt.Sprintf("%d", *loc.Line))
			if loc.Column != nil {
				b.WriteString(fmt.Sprintf(":%d", *loc.Column))
			}
		}
		b.WriteString(": ")
	}
	b.WriteString(level)
	b.WriteString(msg)
	b.WriteString("\n")
	_, _ = io.WriteString(d.w, b.String())
}
