package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// SchemaVersion is the only scanner-pack schema this scanparse knows.
const SchemaVersion = 1

// Pack is one validated scanner pack.
type Pack struct {
	SchemaVersion int          `json:"schema_version"`
	ID            string       `json:"id"`
	Version       string       `json:"version"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Maintainer    string       `json:"maintainer"`
	License       string       `json:"license"`
	Homepage      string       `json:"homepage,omitempty"`
	Tags          []string     `json:"tags,omitempty"`
	Input         string       `json:"input"`
	Detect        []Alt        `json:"detect"`
	Capabilities  Capabilities `json:"capabilities"`
	Mapping       *Mapping     `json:"mapping,omitempty"`
	Adapter       *Adapter     `json:"adapter,omitempty"`
	Fixtures      []Fixture    `json:"fixtures"`
	Lossless      []string     `json:"lossless,omitempty"`

	Canonical     []byte `json:"-"`
	ContentHash   string `json:"-"`
	Source        string `json:"-"`
	Dir           string `json:"-"`
	Trust         string `json:"-"`
	Enabled       bool   `json:"-"`
	Origin        string `json:"-"`
	AdapterStatus string `json:"-"`

	builtinKinds []string
}

// Capabilities declares which verbs may read the pack.
type Capabilities struct {
	Stream   bool `json:"stream,omitempty"`
	Assets   bool `json:"assets,omitempty"`
	Packages bool `json:"packages,omitempty"`
}

// Alt is one detection alternative; exactly one member is set.
type Alt struct {
	Magic *Magic      `json:"magic,omitempty"`
	XML   *XMLDetect  `json:"xml,omitempty"`
	JSON  *JSONDetect `json:"json,omitempty"`
	CSV   *CSVDetect  `json:"csv,omitempty"`
}

type Magic struct {
	Prefix    *string `json:"prefix,omitempty"`
	PrefixHex *string `json:"prefix_hex,omitempty"`
}

type XMLDetect struct {
	Roots     []string `json:"roots"`
	Namespace string   `json:"namespace,omitempty"`
}

type JSONDetect struct {
	Keys     []string  `json:"keys,omitempty"`
	Pointers []Pointer `json:"pointers,omitempty"`
}

type Pointer struct {
	Path    string           `json:"path"`
	Equals  *json.RawMessage `json:"equals,omitempty"`
	Present *bool            `json:"present,omitempty"`
	Type    string           `json:"type,omitempty"`
}

type CSVDetect struct {
	Header []string `json:"header"`
}

// Mapping is the declarative record mapping.
type Mapping struct {
	Stream   []Rule `json:"stream,omitempty"`
	Assets   []Rule `json:"assets,omitempty"`
	Packages []Rule `json:"packages,omitempty"`
}

// Rule emits records of one shared kind from one selection.
type Rule struct {
	Name    string               `json:"name,omitempty"`
	Kind    string               `json:"kind"`
	Parent  string               `json:"parent,omitempty"`
	Foreach string               `json:"foreach,omitempty"`
	Members map[string]ValueSpec `json:"members"`
}

// ValueSpec maps one shared member from one source.
type ValueSpec struct {
	Path      string                     `json:"path,omitempty"`
	From      string                     `json:"from,omitempty"`
	Value     *json.RawMessage           `json:"value,omitempty"`
	Type      string                     `json:"type,omitempty"`
	Time      string                     `json:"time,omitempty"`
	Trim      bool                       `json:"trim,omitempty"`
	Lowercase bool                       `json:"lowercase,omitempty"`
	Many      bool                       `json:"many,omitempty"`
	Split     *string                    `json:"split,omitempty"`
	Values    map[string]json.RawMessage `json:"values,omitempty"`
	Default   *json.RawMessage           `json:"default,omitempty"`
	Optional  bool                       `json:"optional,omitempty"`
}

// Adapter is an executable adapter reference (execution lands in 08.4).
type Adapter struct {
	Command        string `json:"command"`
	Protocol       string `json:"protocol"`
	TimeoutMS      int    `json:"timeout_ms,omitempty"`
	MaxStdoutBytes int64  `json:"max_stdout_bytes,omitempty"`
	MaxLineBytes   int    `json:"max_line_bytes,omitempty"`
	MaxProblems    int    `json:"max_problems,omitempty"`
}

// Fixture is one offline replay case.
type Fixture struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Records  string `json:"records"`
	Problems string `json:"problems,omitempty"`
	Exit     *int   `json:"exit,omitempty"`
}

// Problem is one pack validation finding.
type Problem struct {
	Rule    string
	Path    string
	Message string
}

func (p Problem) Error() string { return p.Rule + ": " + p.Message }

// Problems is a list of validation findings.
type Problems []Problem

func (ps Problems) Error() string {
	if len(ps) == 0 {
		return ""
	}
	msgs := make([]string, len(ps))
	for i, p := range ps {
		msgs[i] = p.Error()
	}
	return strings.Join(msgs, "; ")
}

// Load reads and validates one pack file. Fixture files are checked relative
// to the pack's directory.
func Load(path string) (*Pack, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, filepath.Dir(path), path)
}

// Parse validates pack bytes. dir is the bundle directory; source is the
// diagnostic path.
func Parse(data []byte, dir, source string) (*Pack, error) {
	doc, err := parseDocument(data)
	if err != nil {
		return nil, Problems{{Rule: "pack.metadata", Path: source, Message: err.Error()}}
	}
	p := &Pack{}
	if err := decodeStrict(doc.value, p); err != nil {
		return nil, Problems{{Rule: "pack.metadata", Path: source, Message: unknownMember(err)}}
	}
	p.Canonical = doc.canon
	sum := sha256.Sum256(doc.canon)
	p.ContentHash = "sha256:" + hex.EncodeToString(sum[:])
	p.Source = source
	p.Dir = dir
	p.Origin = "file"
	p.Trust = TrustUnknown
	p.Enabled = false
	if problems := p.validate(); len(problems) > 0 {
		for i := range problems {
			if problems[i].Path == "" {
				problems[i].Path = source
			}
		}
		return nil, problems
	}
	return p, nil
}

// unknownMember turns encoding/json's unknown-field error into a clear pack
// problem.
func unknownMember(err error) string {
	return err.Error()
}

var (
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,63}$`)
	versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)
	tagPattern     = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[^:\s]+$`)
	hexPattern     = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
)

var reservedIDs = []string{"nessus", "nmap", "scanparse", "builtin"}
var reservedRoots = []string{"NessusClientData_v2", "NessusClientData", "nmaprun"}

func (p *Pack) validate() Problems {
	var ps Problems
	add := func(rule, format string, args ...any) {
		ps = append(ps, Problem{Rule: rule, Message: fmt.Sprintf(format, args...)})
	}
	if p.SchemaVersion != SchemaVersion {
		add("pack.metadata", "schema_version must be 1, not %d", p.SchemaVersion)
	}
	switch {
	case p.ID == "":
		add("pack.metadata", "id is required")
	case !idPattern.MatchString(p.ID):
		add("pack.metadata", "id %q is not lowercase ^[a-z][a-z0-9._-]{1,63}$", p.ID)
	case slices.Contains(reservedIDs, p.ID), strings.HasPrefix(p.ID, "scanparse."), strings.HasPrefix(p.ID, "builtin."):
		add("pack.metadata", "id %q is reserved", p.ID)
	}
	if !versionPattern.MatchString(p.Version) {
		add("pack.metadata", "version %q is not x.y.z", p.Version)
	}
	for name, value := range map[string]string{
		"name": p.Name, "description": p.Description, "maintainer": p.Maintainer, "license": p.License,
	} {
		if strings.TrimSpace(value) == "" {
			add("pack.metadata", "%s is required", name)
		}
	}
	if p.Homepage != "" {
		u, err := url.Parse(p.Homepage)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			add("pack.metadata", "homepage must be an https URL without credentials")
		}
	}
	seenTags := map[string]bool{}
	for _, tag := range p.Tags {
		if !tagPattern.MatchString(tag) {
			add("pack.metadata", "tag %q is not key:value", tag)
		}
		if seenTags[tag] {
			add("pack.metadata", "tag %q is repeated", tag)
		}
		seenTags[tag] = true
	}
	switch p.Input {
	case "xml", "json", "jsonl", "csv":
	default:
		add("pack.metadata", "input %q is not xml, json, jsonl or csv", p.Input)
	}
	if p.Mapping != nil && p.Adapter != nil {
		add("pack.metadata", "a pack has a mapping or an adapter, never both")
	}
	if p.Mapping == nil && p.Adapter == nil {
		add("pack.metadata", "a pack needs a mapping or an adapter")
	}
	if len(p.Lossless) > 0 {
		add("pack.metadata", "a local pack cannot declare lossless kinds")
	}
	if len(p.Detect) == 0 {
		add("pack.detect", "detect must list at least one alternative")
	}
	if len(p.Detect) > MaxDetectAlts {
		add("pack.detect", "detect has more than %d alternatives", MaxDetectAlts)
	}
	for i := range p.Detect {
		p.validateAlt(i, add)
	}
	if !p.Capabilities.Stream && !p.Capabilities.Assets && !p.Capabilities.Packages {
		add("pack.mapping", "at least one capability must be true")
	}
	if p.Capabilities.Packages && !p.Capabilities.Assets {
		add("pack.mapping", "packages requires assets")
	}
	if p.Mapping != nil {
		p.validateMapping(add)
	} else {
		p.validateAdapter(add)
	}
	p.validateFixtures(add)
	slices.SortFunc(ps, func(a, b Problem) int {
		if a.Rule != b.Rule {
			return strings.Compare(a.Rule, b.Rule)
		}
		return strings.Compare(a.Message, b.Message)
	})
	return ps
}

func (p *Pack) validateAlt(i int, add func(string, string, ...any)) {
	alt := p.Detect[i]
	set := 0
	if alt.Magic != nil {
		set++
	}
	if alt.XML != nil {
		set++
	}
	if alt.JSON != nil {
		set++
	}
	if alt.CSV != nil {
		set++
	}
	if set != 1 {
		add("pack.detect", "detect[%d] must have exactly one of magic, xml, json or csv", i)
		return
	}
	switch {
	case alt.Magic != nil:
		m := alt.Magic
		if (m.Prefix == nil) == (m.PrefixHex == nil) {
			add("pack.detect", "detect[%d].magic needs exactly one of prefix or prefix_hex", i)
			return
		}
		var b []byte
		if m.Prefix != nil {
			b = []byte(*m.Prefix)
		} else {
			if len(*m.PrefixHex)%2 != 0 || !hexPattern.MatchString(*m.PrefixHex) {
				add("pack.detect", "detect[%d].magic.prefix_hex is not hex", i)
				return
			}
			if _, err := hex.DecodeString(*m.PrefixHex); err != nil {
				add("pack.detect", "detect[%d].magic.prefix_hex is not hex", i)
				return
			}
			b, _ = hex.DecodeString(*m.PrefixHex)
		}
		if len(b) == 0 {
			add("pack.detect", "detect[%d].magic prefix is empty", i)
		}
		if len(b) > 64 {
			add("pack.detect", "detect[%d].magic prefix is longer than 64 bytes", i)
		}
	case alt.XML != nil:
		x := alt.XML
		if len(x.Roots) == 0 || len(x.Roots) > 8 {
			add("pack.detect", "detect[%d].xml.roots must have 1 to 8 names", i)
		}
		seen := map[string]bool{}
		for _, root := range x.Roots {
			if root == "" || strings.ContainsAny(root, " <>\"'") {
				add("pack.detect", "detect[%d].xml root %q is not a local name", i, root)
			}
			if seen[root] {
				add("pack.detect", "detect[%d].xml root %q is repeated", i, root)
			}
			seen[root] = true
			if slices.Contains(reservedRoots, root) {
				add("pack.detect", "detect[%d].xml root %q is a built-in root", i, root)
			}
		}
	case alt.JSON != nil:
		j := alt.JSON
		if len(j.Keys) == 0 && len(j.Pointers) == 0 {
			add("pack.detect", "detect[%d].json needs keys or pointers", i)
		}
		if len(j.Keys) > 16 {
			add("pack.detect", "detect[%d].json.keys has more than 16 names", i)
		}
		if len(j.Pointers) > 16 {
			add("pack.detect", "detect[%d].json.pointers has more than 16 conditions", i)
		}
		for k, ptr := range j.Pointers {
			if err := checkJSONPointer(ptr.Path, false); err != nil {
				add("pack.detect", "detect[%d].json.pointers[%d].path: %v", i, k, err)
			}
			if (ptr.Equals == nil) == (ptr.Present == nil) {
				add("pack.detect", "detect[%d].json.pointers[%d] needs exactly one of equals or present", i, k)
			}
			if ptr.Present != nil && !*ptr.Present {
				add("pack.detect", "detect[%d].json.pointers[%d].present must be true", i, k)
			}
			if ptr.Type != "" {
				switch ptr.Type {
				case "string", "number", "boolean", "object", "array", "null":
				default:
					add("pack.detect", "detect[%d].json.pointers[%d].type %q is unknown", i, k, ptr.Type)
				}
			}
		}
	case alt.CSV != nil:
		c := alt.CSV
		if len(c.Header) == 0 || len(c.Header) > 256 {
			add("pack.detect", "detect[%d].csv.header must have 1 to 256 columns", i)
		}
		seen := map[string]bool{}
		for _, h := range c.Header {
			if h == "" {
				add("pack.detect", "detect[%d].csv header has an empty column", i)
			}
			if seen[h] {
				add("pack.detect", "detect[%d].csv header %q is repeated", i, h)
			}
			seen[h] = true
		}
	}
}

func (p *Pack) validateAdapter(add func(string, string, ...any)) {
	a := p.Adapter
	if a.Command == "" {
		add("pack.mapping", "adapter.command is required")
	} else if strings.ContainsAny(a.Command, `/\`) || a.Command == "." || a.Command == ".." {
		add("pack.mapping", "adapter.command %q must be a program name, not a path", a.Command)
	}
	if a.Protocol != AdapterProtocol {
		add("pack.mapping", "adapter.protocol %q is not %s", a.Protocol, AdapterProtocol)
	}
	if a.TimeoutMS == 0 {
		a.TimeoutMS = 60000
	}
	if a.TimeoutMS < 1000 || a.TimeoutMS > 600000 {
		add("pack.mapping", "adapter.timeout_ms must be 1000..600000")
	}
	if a.MaxStdoutBytes == 0 {
		a.MaxStdoutBytes = 256 << 20
	}
	if a.MaxStdoutBytes < 1<<20 || a.MaxStdoutBytes > 1<<30 {
		add("pack.mapping", "adapter.max_stdout_bytes must be 1 MiB..1 GiB")
	}
	if a.MaxLineBytes == 0 {
		a.MaxLineBytes = 16 << 20
	}
	if a.MaxLineBytes < 1<<10 || a.MaxLineBytes > 16<<20 {
		add("pack.mapping", "adapter.max_line_bytes must be 1 KiB..16 MiB")
	}
	if a.MaxProblems == 0 {
		a.MaxProblems = 1000
	}
	if a.MaxProblems < 1 || a.MaxProblems > 10000 {
		add("pack.mapping", "adapter.max_problems must be 1..10000")
	}
}

func (p *Pack) validateFixtures(add func(string, string, ...any)) {
	if len(p.Fixtures) == 0 || len(p.Fixtures) > 32 {
		add("pack.fixture", "fixtures must have 1 to 32 entries")
	}
	seen := map[string]bool{}
	for i, f := range p.Fixtures {
		if f.Name == "" {
			add("pack.fixture", "fixtures[%d].name is required", i)
		}
		if seen[f.Name] {
			add("pack.fixture", "fixture name %q is repeated", f.Name)
		}
		seen[f.Name] = true
		for label, rel := range map[string]string{"input": f.Input, "records": f.Records, "problems": f.Problems} {
			if rel == "" {
				if label != "problems" {
					add("pack.fixture", "fixtures[%d].%s is required", i, label)
				}
				continue
			}
			if err := checkBundlePath(rel); err != nil {
				add("pack.fixture", "fixtures[%d].%s: %v", i, label, err)
				continue
			}
			full := filepath.Join(p.Dir, filepath.FromSlash(rel))
			realDir, dirErr := filepath.EvalSymlinks(p.Dir)
			realFile, fileErr := filepath.EvalSymlinks(full)
			if dirErr == nil && fileErr == nil {
				relReal, err := filepath.Rel(realDir, realFile)
				if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
					add("pack.fixture", "fixtures[%d].%s %q leaves the bundle through a symlink", i, label, rel)
					continue
				}
			}
			info, err := os.Lstat(full)
			if err != nil {
				add("pack.fixture", "fixtures[%d].%s %q is not readable: %v", i, label, rel, err)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				add("pack.fixture", "fixtures[%d].%s %q is not a regular file", i, label, rel)
			}
			if info.Size() > 16<<20 {
				add("pack.fixture", "fixtures[%d].%s %q is larger than 16 MiB", i, label, rel)
			}
		}
		if f.Exit != nil && p.Adapter == nil {
			add("pack.fixture", "fixtures[%d].exit is only valid for an adapter pack", i)
		}
	}
}

func checkBundlePath(rel string) error {
	if rel == "" {
		return fmt.Errorf("path is empty")
	}
	if strings.Contains(rel, `\`) {
		return fmt.Errorf("path %q has a backslash", rel)
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return fmt.Errorf("path %q is absolute", rel)
	}
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean != rel {
		return fmt.Errorf("path %q is not clean", rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || part == "." || part == "" {
			return fmt.Errorf("path %q leaves the bundle", rel)
		}
	}
	return nil
}

// SharedKinds returns the shared kinds the pack can emit, derived from its
// mapping and capabilities.
func (p *Pack) SharedKinds() []string {
	if p.builtinKinds != nil {
		return append([]string{}, p.builtinKinds...)
	}
	if p.Adapter != nil {
		return p.sortedAdapterKinds()
	}
	var kinds []string
	add := func(k string) {
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if p.Capabilities.Stream {
		add("observation")
	}
	if p.Mapping != nil {
		for _, section := range [][]Rule{p.Mapping.Assets, p.Mapping.Packages} {
			for _, r := range section {
				add(r.Kind)
			}
		}
	}
	return kinds
}

// RuleFor returns a rule by name within a mapping section.
func rulesByName(rules []Rule) map[string]*Rule {
	m := make(map[string]*Rule, len(rules))
	for i := range rules {
		if rules[i].Name != "" {
			m[rules[i].Name] = &rules[i]
		}
	}
	return m
}
