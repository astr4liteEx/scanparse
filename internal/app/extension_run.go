package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"syscall"

	"github.com/astr4liteEx/chainkit/cli"
	"github.com/astr4liteEx/chainkit/extension"
	ckrecord "github.com/astr4liteEx/chainkit/record"
	"github.com/astr4liteEx/chainkit/term"
)

// runExtension lets an extension print records as tables on a terminal, as
// the built-ins do (T1.4, T1.7). Everything else, including anything that
// asks for another output, replaces scanparse as before.
func runExtension(ctx context.Context, ext extension.Extension, args, env []string,
	stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if !cli.IsTerminal(stdout) || unwrapped(args) {
		return passthroughExtension(ctx, ext, args, env, stdin, stdout, stderr)
	}
	answer := (extension.Describer{Env: env}).Describe([]extension.Extension{ext})[ext.Name]
	if answer.Err != nil || answer.Description.Output != "records" {
		return passthroughExtension(ctx, ext, args, env, stdin, stdout, stderr)
	}
	cmd := exec.CommandContext(ctx, ext.Path, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stderr = stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return cli.ExitExtensionFailed, err
	}
	if err := cmd.Start(); err != nil {
		return cli.ExitExtensionFailed, err
	}
	style := term.DetectOS(stdout)
	out := term.NewOutput(stdout, stderr, style, term.Options{
		Tables: true,
		Kinds:  profileAll.kinds(false),
		Tool:   "scanparse",
	})
	sink := &extensionSink{table: out, raw: stdout}
	if err := sink.copy(pipe); err != nil {
		_ = cmd.Wait()
		return cli.ExitProblems, err
	}
	code := waitCode(cmd)
	if err := out.Flush(); err != nil {
		return cli.ExitProblems, err
	}
	return code, nil
}

// passthroughExtension replaces scanparse with the extension, as dispatch does
// when there is no table to draw.
func passthroughExtension(_ context.Context, ext extension.Extension, args, env []string,
	_ io.Reader, _, _ io.Writer) (int, error) {
	return 0, extension.Exec(ext, args, env)
}

// extensionSink separates JSON Lines from other text: records go to the
// table, and text an extension prints itself passes through as it is.
type extensionSink struct {
	table *term.Output
	raw   io.Writer
}

func (s *extensionSink) copy(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			line = bytesTrimSuffix(line, '\n')
			line = bytesTrimSuffix(line, '\r')
			if len(line) > 0 {
				if err := s.one(line); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (s *extensionSink) one(line []byte) error {
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(line, &head); err == nil {
		return s.table.WriteRecord(ckrecord.Rec{Kind: head.Kind, Raw: line, Line: 1})
	}
	_, err := s.raw.Write(append(line, '\n'))
	return err
}

// unwrapped reports arguments that ask for something other than records.
func unwrapped(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		switch arg {
		case "--json", "--help", "-h", "--describe", "--version":
			return true
		}
		if strings.HasPrefix(arg, "__complete") {
			return true
		}
	}
	return false
}

// waitCode is the child's exit code, as a shell gives it: 128 plus the
// signal number when it was killed.
func waitCode(cmd *exec.Cmd) int {
	err := cmd.Wait()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	return cli.ExitExtensionFailed
}

// bytesTrimSuffix removes one trailing byte.
func bytesTrimSuffix(b []byte, c byte) []byte {
	if len(b) > 0 && b[len(b)-1] == c {
		return b[:len(b)-1]
	}
	return b
}
