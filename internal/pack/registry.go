package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const indexVersion = 1

// Trust tiers, matching the source platform vocabulary. Built-in is never a
// local install.
const (
	TrustBuiltin   = "built-in"
	TrustVerified  = "verified"
	TrustLocal     = "local"
	TrustCommunity = "community"
	TrustUnknown   = "unknown"
)

// IndexRecord is one installed pack's local facts.
type IndexRecord struct {
	ID            string            `json:"id"`
	Version       string            `json:"version"`
	ContentHash   string            `json:"content_hash"`
	Trust         string            `json:"trust"`
	Enabled       bool              `json:"enabled"`
	Origin        string            `json:"origin"`
	FixtureHashes map[string]string `json:"fixture_hashes,omitempty"`
	InstalledAt   string            `json:"installed_at"`
}

// Index is the local scanner registry.
type Index struct {
	SchemaVersion int           `json:"schema_version"`
	Packs         []IndexRecord `json:"packs"`
}

// StateDir is ${XDG_STATE_HOME:-$HOME/.local/state}/scanparse/scanners.
func StateDir() (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "scanparse", "scanners"), nil
}

func readIndex(dir string) (Index, error) {
	index := Index{SchemaVersion: indexVersion}
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if errors.Is(err, os.ErrNotExist) {
		return index, nil
	}
	if err != nil {
		return index, err
	}
	if err := json.Unmarshal(data, &index); err != nil {
		return index, fmt.Errorf("registry index: %w", err)
	}
	if index.SchemaVersion != indexVersion {
		return index, fmt.Errorf("registry index schema_version %d is not %d", index.SchemaVersion, indexVersion)
	}
	return index, nil
}

// Installed loads every installed pack. A pack whose content changed since
// install is returned as a problem instead of a usable pack.
func Installed(dir string) ([]*Pack, []Problem, error) {
	index, err := readIndex(dir)
	if err != nil {
		return nil, nil, err
	}
	var packs []*Pack
	var problems []Problem
	for _, rec := range index.Packs {
		packPath := filepath.Join(dir, rec.ID, "pack.yaml")
		p, err := Load(packPath)
		if err != nil {
			problems = append(problems, Problem{Rule: "pack.metadata", Path: packPath, Message: fmt.Sprintf("%s: %v", rec.ID, err)})
			continue
		}
		if p.ID != rec.ID {
			problems = append(problems, Problem{Rule: "pack.metadata", Path: packPath, Message: fmt.Sprintf("installed id %q does not match pack id %q", rec.ID, p.ID)})
			continue
		}
		if p.ContentHash != rec.ContentHash {
			problems = append(problems, Problem{Rule: "pack.metadata", Path: packPath, Message: fmt.Sprintf("%s changed since install (hash %s, expected %s)", rec.ID, p.ContentHash, rec.ContentHash)})
			continue
		}
		switch {
		case rec.Trust == TrustBuiltin:
			problems = append(problems, Problem{Rule: "pack.trust", Path: packPath, Message: fmt.Sprintf("%s is a local install with built-in trust", rec.ID)})
			continue
		case rec.Trust != "" && rec.Trust != TrustUnknown && rec.Trust != TrustLocal && rec.Trust != TrustCommunity && rec.Trust != TrustVerified:
			problems = append(problems, Problem{Rule: "pack.trust", Path: packPath, Message: fmt.Sprintf("%s has unknown trust tier %q", rec.ID, rec.Trust)})
			continue
		case rec.Enabled && rec.Trust == TrustUnknown:
			problems = append(problems, Problem{Rule: "pack.trust", Path: packPath, Message: fmt.Sprintf("%s is enabled without a trust decision", rec.ID)})
			continue
		}
		p.Trust = rec.Trust
		p.Enabled = rec.Enabled
		p.Origin = "local"
		packs = append(packs, p)
	}
	sort.Slice(packs, func(i, j int) bool { return packs[i].ID < packs[j].ID })
	return packs, problems, nil
}

// InstalledRecord returns one install record by id, even when its pack file
// failed to load or its trust/enable state is invalid. The second result is
// false when there is no record for the id.
func InstalledRecord(dir, id string) (IndexRecord, bool, error) {
	index, err := readIndex(dir)
	if err != nil {
		return IndexRecord{}, false, err
	}
	for _, rec := range index.Packs {
		if rec.ID == id {
			return rec, true, nil
		}
	}
	return IndexRecord{}, false, nil
}

// Enabled returns the enabled installed packs, sorted by id.
func Enabled(dir string) ([]*Pack, error) {
	packs, problems, err := Installed(dir)
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, Problems(problems)
	}
	var out []*Pack
	for _, p := range packs {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out, nil
}

// Install validates and copies a pack under dir, recording it unknown and
// disabled unless trust and enable say otherwise.
func Install(dir, file, trust string, enable bool) (IndexRecord, error) {
	if trust == "" {
		trust = TrustUnknown
	}
	switch trust {
	case TrustLocal, TrustCommunity, TrustVerified, TrustUnknown:
	default:
		return IndexRecord{}, fmt.Errorf("trust %q is not local, community or verified", trust)
	}
	if enable && trust == TrustUnknown {
		return IndexRecord{}, fmt.Errorf("--enable requires --trust local, community or verified")
	}
	p, err := Load(file)
	if err != nil {
		return IndexRecord{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return IndexRecord{}, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "index.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return IndexRecord{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return IndexRecord{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	index, err := readIndex(dir)
	if err != nil {
		return IndexRecord{}, err
	}
	rec := IndexRecord{
		ID:            p.ID,
		Version:       p.Version,
		ContentHash:   p.ContentHash,
		Trust:         trust,
		Enabled:       enable,
		Origin:        filepath.Clean(file),
		FixtureHashes: map[string]string{},
		InstalledAt:   time.Now().UTC().Format(time.RFC3339),
	}
	for _, f := range p.Fixtures {
		rel := f.Input
		sum, err := fileHash(filepath.Join(p.Dir, filepath.FromSlash(rel)))
		if err != nil {
			return IndexRecord{}, fmt.Errorf("fixture %s: %w", rel, err)
		}
		rec.FixtureHashes[rel] = sum
		if f.Records != "" {
			sum, err := fileHash(filepath.Join(p.Dir, filepath.FromSlash(f.Records)))
			if err != nil {
				return IndexRecord{}, fmt.Errorf("fixture %s: %w", f.Records, err)
			}
			rec.FixtureHashes[f.Records] = sum
		}
		if f.Problems != "" {
			sum, err := fileHash(filepath.Join(p.Dir, filepath.FromSlash(f.Problems)))
			if err != nil {
				return IndexRecord{}, fmt.Errorf("fixture %s: %w", f.Problems, err)
			}
			rec.FixtureHashes[f.Problems] = sum
		}
	}

	staging, err := os.MkdirTemp(dir, ".staging-")
	if err != nil {
		return IndexRecord{}, err
	}
	defer os.RemoveAll(staging)
	if err := copyPack(p, staging); err != nil {
		return IndexRecord{}, err
	}
	target := filepath.Join(dir, p.ID)
	old := filepath.Join(dir, ".old-"+p.ID)
	_ = os.RemoveAll(old)
	if _, err := os.Lstat(target); err == nil {
		if err := os.Rename(target, old); err != nil {
			return IndexRecord{}, err
		}
	}
	if err := os.Rename(staging, target); err != nil {
		_ = os.Rename(old, target)
		return IndexRecord{}, err
	}
	_ = os.RemoveAll(old)

	replaced := false
	for i := range index.Packs {
		if index.Packs[i].ID == p.ID {
			index.Packs[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		index.Packs = append(index.Packs, rec)
	}
	sort.Slice(index.Packs, func(i, j int) bool { return index.Packs[i].ID < index.Packs[j].ID })
	if err := writeIndex(dir, index); err != nil {
		return IndexRecord{}, err
	}
	return rec, nil
}

// ErrTrustRequired says an enable needs an explicit non-unknown trust tier.
var ErrTrustRequired = errors.New("enabling a scanner requires --trust local, community or verified")

// Enable records a local trust decision and enables one installed pack. The
// trust tier is chosen locally; it is never read from the pack file.
func Enable(dir, id, trust string) (IndexRecord, error) {
	if IsBuiltinID(id) {
		return IndexRecord{}, ErrBuiltin
	}
	switch trust {
	case "", TrustLocal, TrustCommunity, TrustVerified:
	default:
		return IndexRecord{}, fmt.Errorf("trust %q is not local, community or verified", trust)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "index.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return IndexRecord{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return IndexRecord{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	index, err := readIndex(dir)
	if err != nil {
		return IndexRecord{}, err
	}
	for i := range index.Packs {
		rec := &index.Packs[i]
		if rec.ID != id {
			continue
		}
		if trust != "" {
			rec.Trust = trust
		}
		if rec.Trust == "" || rec.Trust == TrustUnknown {
			return IndexRecord{}, ErrTrustRequired
		}
		rec.Enabled = true
		if err := writeIndex(dir, index); err != nil {
			return IndexRecord{}, err
		}
		return *rec, nil
	}
	return IndexRecord{}, fmt.Errorf("no installed scanner %q", id)
}

// Remove deletes one local install and its files. Built-ins are refused.
func Remove(dir, id string) error {
	if IsBuiltinID(id) {
		return ErrBuiltin
	}
	lock, err := os.OpenFile(filepath.Join(dir, "index.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	index, err := readIndex(dir)
	if err != nil {
		return err
	}
	found := false
	var kept []IndexRecord
	for _, rec := range index.Packs {
		if rec.ID == id {
			found = true
			continue
		}
		kept = append(kept, rec)
	}
	if !found {
		return fmt.Errorf("no installed scanner %q", id)
	}
	index.Packs = kept
	if err := os.RemoveAll(filepath.Join(dir, id)); err != nil {
		return err
	}
	return writeIndex(dir, index)
}

// ErrBuiltin marks an attempt to change a built-in scanner.
var ErrBuiltin = errors.New("built-in scanners cannot be installed over, removed or disabled")

// IsBuiltinID reports whether id belongs to an embedded scanner.
func IsBuiltinID(id string) bool {
	for _, builtin := range []string{"nessus", "nmap"} {
		if id == builtin {
			return true
		}
	}
	return false
}

func writeIndex(dir string, index Index) error {
	data, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".index-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, "index.json")); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func copyPack(p *Pack, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	src, err := os.ReadFile(p.Source)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dst, "pack.yaml"), src, 0o600); err != nil {
		return err
	}
	for _, f := range p.Fixtures {
		for _, rel := range []string{f.Input, f.Records, f.Problems} {
			if rel == "" {
				continue
			}
			if err := checkBundlePath(rel); err != nil {
				return err
			}
			from := filepath.Join(p.Dir, filepath.FromSlash(rel))
			to := filepath.Join(dst, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				return err
			}
			if err := copyFile(from, to); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// FixturePaths returns a fixture's bundle-relative paths.
func (f Fixture) FixturePaths() []string {
	var out []string
	for _, rel := range []string{f.Input, f.Records, f.Problems} {
		if rel != "" {
			out = append(out, strings.TrimSpace(rel))
		}
	}
	return out
}
