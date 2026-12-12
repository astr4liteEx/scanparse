package pack

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Detection tiers, strongest first. Built-in roots are tier 0 and are handled
// by the command before local packs are considered.
const (
	TierBuiltin   = 0
	TierMagic     = 1
	TierXMLRoot   = 2
	TierJSONPtr   = 3
	TierJSONKeys  = 4
	TierCSVHeader = 5
)

const (
	maxMagicBytes  = 64
	maxPrologBytes = 8 << 10
	maxDetectJSON  = 1 << 20
	maxCSVHeader   = 64 << 10
)

// Sniff is the bounded prefix detection sees. It is built by Observe without
// consuming the input.
type Sniff struct {
	Prefix        []byte
	XMLRoot       string
	XMLNamespace  string
	JSONRoot      any
	JSONPresent   bool
	CSVHeader     []string
	CSVPresent    bool
	FirstNonSpace byte
}

// Observe peeks at the input within the contract's limits. xmlRoot is the
// root input.Sniff already found for XML.
func Observe(br *bufio.Reader, xmlRoot string) (Sniff, error) {
	s := Sniff{XMLRoot: xmlRoot}
	prefix, err := peekN(br, maxMagicBytes)
	if err != nil {
		return s, err
	}
	if len(prefix) >= 3 && prefix[0] == 0xEF && prefix[1] == 0xBB && prefix[2] == 0xBF {
		prefix = prefix[3:]
	}
	s.Prefix = prefix
	for _, b := range prefix {
		switch b {
		case ' ', '\t', '\r', '\n', '\f':
			continue
		}
		s.FirstNonSpace = b
		break
	}
	if xmlRoot != "" {
		prolog, err := peekN(br, maxPrologBytes)
		if err != nil {
			return s, err
		}
		s.XMLNamespace = rootNamespace(prolog, xmlRoot)
		return s, nil
	}
	switch s.FirstNonSpace {
	case '{':
		data, err := peekN(br, maxDetectJSON)
		if err != nil {
			return s, err
		}
		object, err := firstJSONObject(data)
		if err != nil {
			return s, fmt.Errorf("JSON detection: %w", err)
		}
		s.JSONRoot = object
		s.JSONPresent = true
	case 0:
		return s, nil
	default:
		line, err := peekN(br, maxCSVHeader)
		if err != nil {
			return s, err
		}
		end := bytes.IndexByte(line, '\n')
		if end < 0 {
			if len(line) >= maxCSVHeader {
				return s, fmt.Errorf("CSV header is longer than %d KiB", maxCSVHeader/1024)
			}
			end = len(line)
		}
		headerLine := line[:end]
		if len(headerLine) > 0 && headerLine[len(headerLine)-1] == '\r' {
			headerLine = headerLine[:len(headerLine)-1]
		}
		reader := csv.NewReader(bytes.NewReader(headerLine))
		header, err := reader.Read()
		if err != nil {
			return s, nil
		}
		s.CSVHeader = header
		s.CSVPresent = true
	}
	return s, nil
}

func peekN(br *bufio.Reader, n int) ([]byte, error) {
	limit := br.Size()
	if limit <= 0 || n < limit {
		limit = n
	}
	b, err := br.Peek(limit)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		return b, err
	}
	return b, nil
}

var xmlnsPattern = regexp.MustCompile(`xmlns\s*=\s*("([^"]*)"|'([^']*)')`)

// rootNamespace returns the default namespace declared by the root start tag.
func rootNamespace(prolog []byte, root string) string {
	text := string(prolog)
	needle := "<" + root
	i := strings.Index(text, needle)
	if i < 0 {
		// A prefixed root: match the local part after a colon.
		needle = ":" + root
		i = strings.Index(text, needle)
		if i < 0 {
			return ""
		}
		i -= 1
	}
	rest := text[i:]
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return ""
	}
	tag := rest[:end]
	m := xmlnsPattern.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	if m[2] != "" {
		return m[2]
	}
	return m[3]
}

// firstJSONObject scans the first balanced JSON object. A line that ends before
// the object closes and is not continued is an identification error.
func firstJSONObject(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("input is empty")
	}
	depth := 0
	inString := false
	escape := false
	end := -1
	seen := false
	for i, b := range data {
		if inString {
			if escape {
				escape = false
				continue
			}
			switch b {
			case '\\':
				escape = true
			case '"':
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{':
			depth++
			seen = true
		case '}':
			depth--
			if seen && depth == 0 {
				end = i + 1
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		if len(data) >= maxDetectJSON {
			return nil, fmt.Errorf("first object is larger than 1 MiB")
		}
		return nil, fmt.Errorf("the first object is truncated")
	}
	dec := json.NewDecoder(bytes.NewReader(data[:end]))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, fmt.Errorf("the first value is not an object")
	}
	return v, nil
}

// Candidate names one scanner in an ambiguity answer.
type Candidate struct {
	ID      string
	Version string
	Trust   string
}

func (c Candidate) String() string {
	return fmt.Sprintf("%s %s (%s)", c.ID, c.Version, c.Trust)
}

// Match is the selected pack and the tier that selected it.
type Match struct {
	Pack *Pack
	Tier int
}

// AmbiguousError lists every candidate at the winning tier.
type AmbiguousError struct {
	Tier       int
	Candidates []Candidate
}

func (e *AmbiguousError) Error() string {
	parts := make([]string, len(e.Candidates))
	for i, c := range e.Candidates {
		parts[i] = c.String()
	}
	return fmt.Sprintf("ambiguous scanner detection: %s; use scanparse scanners list and --scanner <id>", strings.Join(parts, ", "))
}

// Select evaluates every pack and returns the single best match. A nil match
// with no error means no pack matched.
func Select(packs []*Pack, s Sniff) (Match, error) {
	best := -1
	var picked []*Pack
	for _, p := range packs {
		tier, matched := p.match(s)
		if !matched {
			continue
		}
		switch {
		case best < 0 || tier < best:
			best = tier
			picked = []*Pack{p}
		case tier == best:
			picked = append(picked, p)
		}
	}
	if best < 0 {
		return Match{}, nil
	}
	if len(picked) > 1 {
		sort.Slice(picked, func(i, j int) bool { return picked[i].ID < picked[j].ID })
		candidates := make([]Candidate, len(picked))
		for i, p := range picked {
			candidates[i] = Candidate{ID: p.ID, Version: p.Version, Trust: p.Trust}
		}
		return Match{}, &AmbiguousError{Tier: best, Candidates: candidates}
	}
	return Match{Pack: picked[0], Tier: best}, nil
}

func (p *Pack) match(s Sniff) (int, bool) {
	best := -1
	for _, alt := range p.Detect {
		tier, ok := matchAlt(alt, s)
		if !ok {
			continue
		}
		if best < 0 || tier < best {
			best = tier
		}
	}
	return best, best >= 0
}

func matchAlt(alt Alt, s Sniff) (int, bool) {
	switch {
	case alt.Magic != nil:
		want := magicBytes(alt.Magic)
		got := s.Prefix
		if len(got) < len(want) {
			return TierMagic, false
		}
		return TierMagic, bytes.Equal(got[:len(want)], want)
	case alt.XML != nil:
		if s.XMLRoot == "" {
			return TierXMLRoot, false
		}
		for _, root := range alt.XML.Roots {
			if root == s.XMLRoot {
				if alt.XML.Namespace == "" || alt.XML.Namespace == s.XMLNamespace {
					return TierXMLRoot, true
				}
			}
		}
		return TierXMLRoot, false
	case alt.JSON != nil:
		if !s.JSONPresent {
			return TierJSONKeys, false
		}
		for _, ptr := range alt.JSON.Pointers {
			if !pointerHolds(s.JSONRoot, ptr) {
				return TierJSONPtr, false
			}
		}
		if len(alt.JSON.Pointers) > 0 {
			return TierJSONPtr, true
		}
		object, ok := s.JSONRoot.(map[string]any)
		if !ok {
			return TierJSONKeys, false
		}
		for _, key := range alt.JSON.Keys {
			if _, ok := object[key]; !ok {
				return TierJSONKeys, false
			}
		}
		return TierJSONKeys, true
	case alt.CSV != nil:
		if !s.CSVPresent || len(alt.CSV.Header) != len(s.CSVHeader) {
			return TierCSVHeader, false
		}
		for i := range alt.CSV.Header {
			if alt.CSV.Header[i] != s.CSVHeader[i] {
				return TierCSVHeader, false
			}
		}
		return TierCSVHeader, true
	}
	return -1, false
}

func magicBytes(m *Magic) []byte {
	if m.Prefix != nil {
		return []byte(*m.Prefix)
	}
	b, _ := strconv.ParseUint("0", 10, 8)
	_ = b
	return decodeHex(*m.PrefixHex)
}

func decodeHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		n, _ := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		out[i] = byte(n)
	}
	return out
}

func pointerHolds(root any, ptr Pointer) bool {
	values := resolvePointer(root, ptr.Path)
	if ptr.Present != nil && *ptr.Present {
		return len(values) > 0
	}
	if ptr.Equals != nil {
		var want any
		if err := json.Unmarshal(*ptr.Equals, &want); err != nil {
			return false
		}
		for _, got := range values {
			if jsonEqual(got, want) {
				return true
			}
		}
		return false
	}
	if ptr.Type != "" {
		for _, got := range values {
			if jsonType(got) == ptr.Type {
				return true
			}
		}
	}
	return false
}

func jsonEqual(a, b any) bool {
	an, aok := a.(json.Number)
	bn, bok := b.(json.Number)
	if aok && bok {
		af, aerr := an.Float64()
		bf, berr := bn.Float64()
		return aerr == nil && berr == nil && af == bf
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			other, ok := bv[k]
			if !ok || !jsonEqual(v, other) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !jsonEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return ""
}
