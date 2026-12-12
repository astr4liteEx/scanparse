package app

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/astr4liteEx/chainkit/cli"

	"github.com/astr4liteEx/scanparse/internal/pack"
	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// chosenScanner is an explicit --scanner selection. Pack is nil for a
// built-in scanner; Desc is the same contract view either way.
type chosenScanner struct {
	Pack *pack.Pack
	Desc scanner.Descriptor
}

// chooseScanner resolves --scanner. An empty id means content detection.
// An unknown, disabled or untrusted id is a usage error (2), as the scanner
// contract says; a known scanner that cannot read the input is not decided
// here.
func chooseScanner(verb, id string) (*chosenScanner, error) {
	if id == "" {
		return nil, nil
	}
	if s, ok := scanner.Lookup(scanner.Name(id)); ok {
		return &chosenScanner{Desc: s.Descriptor()}, nil
	}
	dir, err := pack.StateDir()
	if err != nil {
		return nil, cli.Exit(cli.ExitProblems, fmt.Errorf("%s: %w", verb, err))
	}
	packs, _, err := pack.Installed(dir)
	if err != nil {
		return nil, cli.Exit(cli.ExitProblems, fmt.Errorf("%s: %w", verb, err))
	}
	for _, p := range packs {
		if p.ID != id {
			continue
		}
		if err := checkSelection(verb, p); err != nil {
			return nil, err
		}
		return &chosenScanner{Pack: p, Desc: p.Descriptor()}, nil
	}
	// A record whose pack failed to load is not selectable either. Read the
	// record so a disabled or untrusted install gets the specific refusal.
	if rec, ok, err := pack.InstalledRecord(dir, id); err == nil && ok {
		if !rec.Enabled {
			return nil, cli.Usagef("%s: scanner %q is installed but disabled; run scanparse scanners enable %s", verb, id, id)
		}
		if rec.Trust == "" || rec.Trust == pack.TrustUnknown {
			return nil, cli.Usagef("%s: scanner %q is untrusted; run scanparse scanners enable %s --trust local, community or verified", verb, id, id)
		}
		return nil, cli.Usagef("%s: scanner %q is installed but not usable; run scanparse scanners describe %s", verb, id, id)
	}
	return nil, cli.Usagef("%s: unknown scanner %q; run scanparse scanners list", verb, id)
}

func checkSelection(verb string, p *pack.Pack) error {
	switch {
	case !p.Enabled:
		return cli.Usagef("%s: scanner %q is installed but disabled; run scanparse scanners enable %s", verb, p.ID, p.ID)
	case p.Trust == "" || p.Trust == pack.TrustUnknown:
		return cli.Usagef("%s: scanner %q is untrusted; run scanparse scanners enable %s --trust local, community or verified", verb, p.ID, p.ID)
	}
	return nil
}

// scannerCandidates names the scanners a scan-reading verb can currently
// select, for an unknown-input message that requires --scanner.
func scannerCandidates() string {
	var ids []string
	for _, s := range scanner.All() {
		ids = append(ids, string(s.Descriptor().Name))
	}
	if dir, err := pack.StateDir(); err == nil {
		if packs, _, err := pack.Installed(dir); err == nil {
			for _, p := range packs {
				if p.Enabled {
					ids = append(ids, p.ID+" "+p.Version+" ("+p.Trust+")")
				}
			}
		}
	}
	return strings.Join(ids, ", ")
}

// recordStream reports whether a JSON Lines input starts with a scanparse
// record rather than a scanner export. --scanner on such a stream is a usage
// error: the record already names its scanner.
func recordStream(br *bufio.Reader) bool {
	sniff, err := pack.Observe(br, "")
	if err != nil || !sniff.JSONPresent {
		return false
	}
	obj, ok := sniff.JSONRoot.(map[string]any)
	if !ok {
		return false
	}
	kind, _ := obj["kind"].(string)
	switch kind {
	case "observation", "nessus-result", "nessus-item", "nessus-host", "nessus-scan", "nessus-service",
		"host", "component", "service", "problem", "scanparse-scanner":
		return true
	}
	return false
}
