// Package pack loads, validates, detects and replays scanparse's declarative
// scanner packs (schema version 1). A pack is data: metadata, detection rules,
// capabilities, an optional mapping or adapter reference, and fixtures. Data
// packs never execute anything.
package pack

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Pack limits from the scanner-pack contract.
const (
	MaxPackBytes  = 1 << 20
	MaxDepth      = 32
	MaxNodes      = 10000
	MaxDetectAlts = 8
)

// document is a parsed pack document before typed validation.
type document struct {
	value map[string]any
	canon []byte
}

// parseDocument reads one YAML 1.2 or JSON document with the pack limits and
// the YAML safety rules: no anchors, aliases, tags, merge keys, duplicate keys
// or multiple documents.
func parseDocument(data []byte) (*document, error) {
	if len(data) > MaxPackBytes {
		return nil, fmt.Errorf("pack is larger than %d bytes", MaxPackBytes)
	}
	var v any
	var err error
	if firstNonSpace(data) == '{' {
		v, err = parseJSON(data)
	} else {
		v, err = parseYAML(data)
	}
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("pack must be one object")
	}
	canon, err := canonicalJSON(obj)
	if err != nil {
		return nil, err
	}
	return &document{value: obj, canon: canon}, nil
}

func firstNonSpace(data []byte) byte {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n', '\f':
			continue
		}
		return b
	}
	return 0
}

// parseJSON reads one JSON value, rejecting duplicate keys, trailing data and
// values past the depth or node limit.
func parseJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	nodes := 0
	v, err := jsonValue(dec, 1, &nodes)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing %v after the pack document", tok)
		}
		return nil, err
	}
	return v, nil
}

func jsonValue(dec *json.Decoder, depth int, nodes *int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("pack nests deeper than %d levels", MaxDepth)
	}
	*nodes++
	if *nodes > MaxNodes {
		return nil, fmt.Errorf("pack has more than %d nodes", MaxNodes)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("JSON object key is not a string")
				}
				if seen[key] {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = true
				v, err := jsonValue(dec, depth+1, nodes)
				if err != nil {
					return nil, err
				}
				obj[key] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := jsonValue(dec, depth+1, nodes)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", t)
		}
	case string, json.Number, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("unexpected JSON token %v", t)
	}
}

var yamlCoreTags = map[string]bool{
	"!!str": true, "!!int": true, "!!float": true, "!!bool": true,
	"!!null": true, "!!map": true, "!!seq": true,
}

// parseYAML reads one YAML document through yaml.v3's node tree so unsafe
// constructs can be refused before conversion.
func parseYAML(data []byte) (any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("pack is empty")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("pack must be one YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	nodes := 0
	return yamlValue(&doc, 1, &nodes)
}

func yamlValue(n *yaml.Node, depth int, nodes *int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("pack nests deeper than %d levels", MaxDepth)
	}
	*nodes++
	if *nodes > MaxNodes {
		return nil, fmt.Errorf("pack has more than %d nodes", MaxNodes)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, errors.New("YAML document has no value")
		}
		return yamlValue(n.Content[0], depth, nodes)
	}
	if n.Anchor != "" {
		return nil, fmt.Errorf("line %d: YAML anchors are not allowed", n.Line)
	}
	if !yamlCoreTags[n.Tag] {
		return nil, fmt.Errorf("line %d: YAML tag %q is not allowed", n.Line, n.Tag)
	}
	switch n.Kind {
	case yaml.MappingNode:
		obj := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Anchor != "" {
				return nil, fmt.Errorf("line %d: YAML anchors are not allowed", key.Line)
			}
			if key.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: non-scalar YAML keys are not allowed", key.Line)
			}
			if key.Value == "<<" {
				return nil, fmt.Errorf("line %d: YAML merge keys are not allowed", key.Line)
			}
			if key.Tag != "!!str" && key.Tag != "!!int" && key.Tag != "!!bool" {
				return nil, fmt.Errorf("line %d: unsupported YAML key tag %q", key.Line, key.Tag)
			}
			if _, exists := obj[key.Value]; exists {
				return nil, fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
			}
			v, err := yamlValue(n.Content[i+1], depth+1, nodes)
			if err != nil {
				return nil, err
			}
			obj[key.Value] = v
		}
		return obj, nil
	case yaml.SequenceNode:
		arr := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, err := yamlValue(item, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case yaml.AliasNode:
		return nil, fmt.Errorf("line %d: YAML aliases are not allowed", n.Line)
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return nil, nil
		case "!!bool":
			switch strings.ToLower(n.Value) {
			case "true":
				return true, nil
			case "false":
				return false, nil
			}
			return nil, fmt.Errorf("line %d: unsupported YAML boolean %q", n.Line, n.Value)
		case "!!int", "!!float":
			return json.Number(n.Value), nil
		default:
			return n.Value, nil
		}
	default:
		return nil, fmt.Errorf("line %d: unsupported YAML node", n.Line)
	}
}

// canonicalJSON returns the sorted, compact canonical form of a document.
func canonicalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// decodeStrict decodes a generic document into typed pack members, rejecting
// unknown members. Top-level x-* members are preserved in the canonical hash
// but have no meaning to scanparse.
func decodeStrict(doc map[string]any, dst any) error {
	clean := make(map[string]any, len(doc))
	for k, v := range doc {
		if strings.HasPrefix(k, "x-") {
			continue
		}
		clean[k] = v
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing pack members")
	}
	return nil
}

// sortedKeys helps diagnostics and deterministic answers.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
