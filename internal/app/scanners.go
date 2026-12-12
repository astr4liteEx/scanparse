package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/pack"
	"github.com/astr4liteEx/scanparse/internal/record"
	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// scannersCommand is the `scanners` administrative command group.
func scannersCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scanners",
		Short: "List, describe, validate, install, enable and remove scanner packs",
		Long: "Manage the scanner packs scanparse can read. Nessus and nmap are built in\n" +
			"and always enabled; everything else is a local install.\n\n" +
			"Detection order is built-in roots, then a magic prefix, an XML root, JSON\n" +
			"pointers, JSON keys and a CSV header. One match wins; zero or several\n" +
			"matches are refused, and `scanparse <verb> --scanner <id>` is the explicit\n" +
			"escape. Installed packs are unknown and disabled until both `--trust` and\n" +
			"`--enable` record a local decision.\n\n" +
			"Adapter packs execute a trusted program on PATH. scanparse bounds its time,\n" +
			"output and environment but does not sandbox it: only install, enable or run\n" +
			"an adapter you trust.",
		Example: "  scanparse scanners list --enabled\n" +
			"  scanparse scanners describe acme\n" +
			"  scanparse scanners validate ./acme/pack.yaml\n" +
			"  scanparse scanners install ./acme/pack.yaml --trust local --enable\n" +
			"  scanparse scanners enable acme --trust local\n" +
			"  scanparse scanners remove acme\n" +
			"  scanparse results --scanner acme scan.xml",
		RunE: func(*cobra.Command, []string) error {
			return cli.Usagef("scanners: name list, describe, validate, install, enable or remove")
		},
	}
	cmd.AddCommand(scannersListCommand(), scannersDescribeCommand(), scannersValidateCommand(), scannersInstallCommand(), scannersEnableCommand(), scannersRemoveCommand())
	return cmd
}

func scannersListCommand() *cobra.Command {
	var enabledOnly bool
	cmd := &cobra.Command{
		Use:     "list",
		Short:   "List built-in and installed scanner packs",
		Example: "  scanparse scanners list\n  scanparse scanners list --enabled --json",
		RunE: func(cmd *cobra.Command, _ []string) error {
			packs := pack.Builtins()
			dir, err := pack.StateDir()
			if err != nil {
				return cli.Exit(cli.ExitProblems, fmt.Errorf("scanners: %w", err))
			}
			installed, problems, err := pack.Installed(dir)
			if err != nil {
				writePackProblems(cmd, pack.Problems{{Rule: "pack.metadata", Path: dir, Message: err.Error()}})
				return cli.ErrProblems
			}
			if len(problems) > 0 {
				writePackProblems(cmd, problems)
			}
			packs = append(packs, installed...)
			terminal := stdoutIsTerminal(cmd.OutOrStdout()) && !jsonFlag(cmd)
			for _, p := range packs {
				if enabledOnly && !p.Enabled {
					continue
				}
				if terminal {
					writeScannerTable(cmd.OutOrStdout(), p)
					continue
				}
				if err := writeScannerRecord(cmd.OutOrStdout(), p); err != nil {
					return cli.Exit(cli.ExitProblems, err)
				}
			}
			if len(problems) > 0 {
				return cli.ErrProblems
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&enabledOnly, "enabled", false, "Show only enabled scanners")
	return cmd
}

func scannersDescribeCommand() *cobra.Command {
	var run bool
	cmd := &cobra.Command{
		Use:     "describe <id|file>",
		Short:   "Describe one built-in, installed or file scanner pack",
		Example: "  scanparse scanners describe acme\n  scanparse scanners describe ./acme/pack.yaml\n  scanparse scanners describe acme --run",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return cli.Usagef("scanners describe: name one id or file")
			}
			p, err := describePack(args[0])
			if err != nil {
				if _, ok := err.(pack.Problems); ok {
					writePackProblems(cmd, err.(pack.Problems))
					return cli.ErrProblems
				}
				return cli.Exit(cli.ExitProblems, fmt.Errorf("scanners describe: %w", err))
			}
			if run && p.Adapter == nil {
				return cli.Usagef("scanners describe: --run is only for adapter packs")
			}
			if run && p.Adapter != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "scanparse: %s: adapter %s is trusted code; scanparse does not sandbox it\n", p.ID, p.Adapter.Command)
				if _, err := p.DescribeAdapter(); err != nil {
					p.AdapterStatus = err.Error()
					if writeErr := writeScannerRecord(cmd.OutOrStdout(), p); writeErr != nil {
						return cli.Exit(cli.ExitProblems, writeErr)
					}
					writePackProblems(cmd, pack.Problems{{Rule: "adapter.describe", Path: p.Source, Message: err.Error()}})
					return cli.Exit(cli.ExitUnavailable, nil)
				}
				p.AdapterStatus = "ok"
			}
			return writeScannerRecord(cmd.OutOrStdout(), p)
		},
	}
	cmd.Flags().BoolVar(&run, "run", false, "Run the adapter --describe handshake (adapter packs)")
	return cmd
}

func scannersValidateCommand() *cobra.Command {
	var run bool
	cmd := &cobra.Command{
		Use:     "validate <file>...",
		Short:   "Validate scanner pack files and replay data fixtures",
		Example: "  scanparse scanners validate ./acme/pack.yaml\n  scanparse scanners validate ./acme/pack.yaml --run",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cli.Usagef("scanners validate: name at least one pack file")
			}
			var problems pack.Problems
			for _, name := range args {
				p, err := pack.Load(name)
				if err != nil {
					problems = append(problems, problemsOf(err)...)
					continue
				}
				if run && p.Adapter != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "scanparse: %s: adapter %s is trusted code; scanparse does not sandbox it\n", p.ID, p.Adapter.Command)
					problems = append(problems, pack.ReplayAdapter(p, true)...)
					continue
				}
				problems = append(problems, pack.Replay(p)...)
			}
			if len(problems) > 0 {
				writePackProblems(cmd, problems)
				return cli.ErrProblems
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&run, "run", false, "Run adapter fixtures (adapter packs)")
	return cmd
}

func scannersInstallCommand() *cobra.Command {
	var trust string
	var enable bool
	cmd := &cobra.Command{
		Use:     "install <file>",
		Short:   "Install a scanner pack locally, unknown and disabled by default",
		Example: "  scanparse scanners install ./acme/pack.yaml\n  scanparse scanners install ./acme/pack.yaml --trust local --enable",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return cli.Usagef("scanners install: name one pack file")
			}
			if trust == pack.TrustBuiltin {
				return cli.Usagef("scanners install: --trust built-in is reserved for embedded packs")
			}
			if enable && (trust == "" || trust == pack.TrustUnknown) {
				return cli.Usagef("scanners install: --enable requires --trust local, community or verified")
			}
			dir, err := pack.StateDir()
			if err != nil {
				return cli.Exit(cli.ExitProblems, fmt.Errorf("scanners install: %w", err))
			}
			rec, err := pack.Install(dir, args[0], trust, enable)
			if err != nil {
				if problems, ok := err.(pack.Problems); ok {
					writePackProblems(cmd, problems)
					return cli.ErrProblems
				}
				writePackProblems(cmd, pack.Problems{{Rule: "pack.fixture", Path: args[0], Message: err.Error()}})
				return cli.ErrProblems
			}
			p, err := pack.Load(filepath.Join(dir, rec.ID, "pack.yaml"))
			if err != nil {
				return cli.Exit(cli.ExitProblems, err)
			}
			p.Trust, p.Enabled, p.Origin = rec.Trust, rec.Enabled, "local"
			if p.Adapter != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "scanparse: adapter packs are trusted code; scanparse does not sandbox them")
			}
			return writeScannerRecord(cmd.OutOrStdout(), p)
		},
	}
	cmd.Flags().StringVar(&trust, "trust", "", "Record trust: local, community or verified (default unknown)")
	cmd.Flags().BoolVar(&enable, "enable", false, "Enable detection after an explicit trust decision")
	return cmd
}

func scannersEnableCommand() *cobra.Command {
	var trust string
	cmd := &cobra.Command{
		Use:     "enable <id>",
		Short:   "Record a local trust decision and enable one installed scanner",
		Example: "  scanparse scanners enable acme --trust local",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return cli.Usagef("scanners enable: name one scanner id")
			}
			id := args[0]
			if pack.IsBuiltinID(id) {
				return cli.Usagef("scanners enable: %s is a built-in scanner and is always enabled", id)
			}
			switch trust {
			case "", pack.TrustLocal, pack.TrustCommunity, pack.TrustVerified:
			case pack.TrustBuiltin:
				return cli.Usagef("scanners enable: --trust built-in is reserved for embedded packs")
			case pack.TrustUnknown:
				return cli.Usagef("scanners enable: --trust unknown cannot enable a scanner")
			default:
				return cli.Usagef("scanners enable: --trust must be local, community or verified")
			}
			dir, err := pack.StateDir()
			if err != nil {
				return cli.Exit(cli.ExitProblems, fmt.Errorf("scanners enable: %w", err))
			}
			rec, err := pack.Enable(dir, id, trust)
			if err != nil {
				if errors.Is(err, pack.ErrTrustRequired) {
					return cli.Usagef("scanners enable: %v", err)
				}
				writePackProblems(cmd, pack.Problems{{Rule: "pack.trust", Path: id, Message: err.Error()}})
				return cli.ErrProblems
			}
			p, err := pack.Load(filepath.Join(dir, rec.ID, "pack.yaml"))
			if err != nil {
				return cli.Exit(cli.ExitProblems, err)
			}
			p.Trust, p.Enabled, p.Origin = rec.Trust, rec.Enabled, "local"
			return writeScannerRecord(cmd.OutOrStdout(), p)
		},
	}
	cmd.Flags().StringVar(&trust, "trust", "", "Record trust: local, community or verified (default: keep the current tier)")
	return cmd
}

func scannersRemoveCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "remove <id>",
		Short:   "Remove one local scanner install",
		Example: "  scanparse scanners remove acme",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return cli.Usagef("scanners remove: name one scanner id")
			}
			if pack.IsBuiltinID(args[0]) {
				return cli.Usagef("scanners remove: %s is a built-in scanner", args[0])
			}
			dir, err := pack.StateDir()
			if err != nil {
				return cli.Exit(cli.ExitProblems, fmt.Errorf("scanners remove: %w", err))
			}
			if err := pack.Remove(dir, args[0]); err != nil {
				if err == pack.ErrBuiltin {
					return cli.Usagef("scanners remove: %v", err)
				}
				writePackProblems(cmd, pack.Problems{{Rule: "pack.metadata", Path: args[0], Message: err.Error()}})
				return cli.ErrProblems
			}
			return nil
		},
	}
	return cmd
}

// describePack resolves an id or an existing file.
func describePack(arg string) (*pack.Pack, error) {
	if info, err := os.Stat(arg); err == nil && info.Mode().IsRegular() {
		return pack.Load(arg)
	}
	if p, ok := builtinPack(arg); ok {
		return p, nil
	}
	dir, err := pack.StateDir()
	if err != nil {
		return nil, err
	}
	packs, _, err := pack.Installed(dir)
	if err != nil {
		return nil, err
	}
	for _, p := range packs {
		if p.ID == arg {
			return p, nil
		}
	}
	return nil, fmt.Errorf("unknown scanner %q", arg)
}

func builtinPack(id string) (*pack.Pack, bool) {
	for _, s := range scanner.All() {
		if string(s.Descriptor().Name) == id {
			return pack.FromDescriptor(s.Descriptor()), true
		}
	}
	return nil, false
}

func writeScannerRecord(w io.Writer, p *pack.Pack) error {
	return ckrecord.Emit(w, pack.ScannerRecord(p))
}

func writeScannerTable(w io.Writer, p *pack.Pack) {
	protocol := "-"
	if p.Adapter != nil {
		protocol = p.Adapter.Protocol
	}
	fmt.Fprintf(w, "%-10s %-9s %-5s %-9s %-7s %-9s %-20s %s\n",
		p.ID, p.Version, p.Input, p.Trust, enabledWord(p.Enabled), p.Origin, protocol, strings.Join(p.SharedKinds(), ","))
}

func enabledWord(enabled bool) string {
	if enabled {
		return "yes"
	}
	return "no"
}

func problemsOf(err error) pack.Problems {
	if problems, ok := err.(pack.Problems); ok {
		return problems
	}
	return pack.Problems{{Rule: "pack.metadata", Message: err.Error()}}
}

// writePackProblems writes one problem record per finding and one stderr line.
func writePackProblems(cmd *cobra.Command, problems pack.Problems) {
	d := diag.New(cmd.ErrOrStderr())
	for _, problem := range problems {
		d.ErrorRule(diag.Path(problem.Path), problem.Rule, problem.Message)
	}
	for _, p := range d.Problems() {
		_, _ = cmd.OutOrStdout().Write(record.AppendProblem(nil, p))
		_, _ = cmd.OutOrStdout().Write([]byte{'\n'})
	}
}
