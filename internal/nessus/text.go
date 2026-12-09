// Entity references, resolved by hand: the five predefined entities and
// numeric character references. A DTD is refused, so no other named entity
// can be defined; one is an error.

package nessus

import (
	"fmt"
	"strconv"
	"strings"
)

type resolved int

const (
	resolvedUnknown resolved = iota
	resolvedChar
	resolvedReplaced
)

// resolveRef resolves the text between & and ;.
func resolveRef(name string) (rune, resolved) {
	switch name {
	case "amp":
		return '&', resolvedChar
	case "lt":
		return '<', resolvedChar
	case "gt":
		return '>', resolvedChar
	case "quot":
		return '"', resolvedChar
	case "apos":
		return '\'', resolvedChar
	}
	if !strings.HasPrefix(name, "#") {
		return 0, resolvedUnknown
	}
	num := name[1:]
	base := 10
	if len(num) > 0 && (num[0] == 'x' || num[0] == 'X') {
		base = 16
		num = num[1:]
	}
	n, err := strconv.ParseUint(num, base, 32)
	if err != nil || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) {
		return 0, resolvedReplaced
	}
	return rune(n), resolvedChar
}

// unescapeRaw unescapes an attribute value. It names the first unknown entity
// and counts numeric references that became U+FFFD.
func unescapeRaw(raw []byte, replaced *uint64) (string, error) {
	if !strings.ContainsRune(string(raw), '&') {
		return string(raw), nil
	}
	var out strings.Builder
	rest := raw
	for {
		i := strings.IndexByte(string(rest), '&')
		if i < 0 {
			out.Write(rest)
			return out.String(), nil
		}
		out.Write(rest[:i])
		after := rest[i+1:]
		end := strings.IndexByte(string(after), ';')
		if end < 0 {
			return "", fmt.Errorf("an & with no closing ; in %q", string(raw))
		}
		r, how := resolveRef(string(after[:end]))
		switch how {
		case resolvedChar:
			out.WriteRune(r)
		case resolvedReplaced:
			*replaced++
			out.WriteRune('\uFFFD')
		default:
			return "", fmt.Errorf("unknown entity &%s;", string(after[:end]))
		}
		rest = after[end+1:]
	}
}
