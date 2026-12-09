// Package cpe reads the CPE names scanners report and writes the forms that
// lookups take. A name keeps its version apart from its product, because an
// inventory lets a person correct the version on its own.
package cpe

import (
	"net/url"
	"regexp"
	"strings"
)

// Name is one CPE name, unescaped and in lower case.
type Name struct {
	// Part is a (application), o (operating system) or h (hardware).
	Part, Vendor, Product, Version string
	// Qualifiers are the components after the version: update, edition and
	// so on. They narrow the product, so they are never dropped.
	Qualifiers []string
	// Unofficial marks Tenable's x-cpe names, which no dictionary lists:
	// they tell two products apart in one scan and mean nothing elsewhere.
	Unofficial bool
}

const (
	uriPrefix        = "cpe:/"
	formattedPrefix  = "cpe:2.3:"
	unofficialPrefix = "x-cpe:/"
)

// Parse reads a CPE 2.2 URI, a CPE 2.3 formatted string or Tenable's x-cpe
// form. The part, vendor and product must be specific.
func Parse(s string) (Name, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	var n Name
	var fields []string
	switch {
	case strings.HasPrefix(s, formattedPrefix):
		fields = splitEscaped(s[len(formattedPrefix):])
	case strings.HasPrefix(s, uriPrefix), strings.HasPrefix(s, unofficialPrefix):
		n.Unofficial = strings.HasPrefix(s, unofficialPrefix)
		_, rest, _ := strings.Cut(s, ":/")
		for _, f := range strings.Split(rest, ":") {
			plain, err := url.PathUnescape(f)
			if err != nil {
				return Name{}, false
			}
			fields = append(fields, plain)
		}
	}
	if len(fields) < 3 || len(fields) > 11 || !strings.Contains("aoh", fields[0]) || len(fields[0]) != 1 {
		return Name{}, false
	}
	for i, f := range fields {
		if strings.ContainsAny(f, " \t\r\n") || len(f) > 200 {
			return Name{}, false
		}
		if f == "*" || f == "-" {
			fields[i] = ""
		}
	}
	n.Part, n.Vendor, n.Product = fields[0], fields[1], fields[2]
	if n.Vendor == "" || n.Product == "" {
		return Name{}, false
	}
	if len(fields) > 3 {
		n.Version = fields[3]
		n.Qualifiers = fields[4:]
	}
	for len(n.Qualifiers) > 0 && n.Qualifiers[len(n.Qualifiers)-1] == "" {
		n.Qualifiers = n.Qualifiers[:len(n.Qualifiers)-1]
	}
	if len(n.Qualifiers) == 0 {
		n.Qualifiers = nil
	}
	return n, true
}

// splitEscaped splits a formatted string at its unescaped colons and drops
// the backslashes.
func splitEscaped(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(out, b.String())
}

// Key names the product alone, as a:apache:tomcat. Two names with one key
// are the same product, whatever their versions.
func (n Name) Key() string { return n.Part + ":" + n.Vendor + ":" + n.Product }

// Qualified reports whether anything narrows the product beyond its version.
func (n Name) Qualified() bool { return len(n.Qualifiers) > 0 }

// VersionWithUpdate is the version a name writes as a version and an update,
// as OpenSSH's 8.4p1 is cpe:/a:openbsd:openssh:8.4:p1. It is "" unless
// there is exactly one qualifier.
func (n Name) VersionWithUpdate() string {
	if n.Version == "" || len(n.Qualifiers) != 1 {
		return ""
	}
	return n.Version + n.Qualifiers[0]
}

var plain = regexp.MustCompile(`^[a-z0-9._-]+$`)

// Plain reports whether the name needs no escaping, the only form kb takes.
func (n Name) Plain() bool {
	for _, f := range append([]string{n.Vendor, n.Product}, n.Qualifiers...) {
		if f != "" && !plain.MatchString(f) {
			return false
		}
	}
	return !n.Unofficial
}

// String is the product as a CPE 2.2 URI without its version, which is how
// an inventory keeps it.
func (n Name) String() string {
	prefix := uriPrefix
	if n.Unofficial {
		prefix = unofficialPrefix
	}
	fields := []string{n.Part, escapeURI(n.Vendor), escapeURI(n.Product)}
	if n.Qualified() {
		fields = append(fields, "")
		for _, q := range n.Qualifiers {
			fields = append(fields, escapeURI(q))
		}
	}
	return prefix + strings.Join(fields, ":")
}

// escapeURI percent-encodes what a CPE 2.2 URI cannot hold.
func escapeURI(s string) string {
	return strings.NewReplacer(":", "%3a", "/", "%2f").Replace(url.PathEscape(s))
}

// Formatted is the CPE 2.3 formatted string for one version.
func (n Name) Formatted(version string) string {
	fields := []string{n.Part, escapeFormatted(n.Vendor), escapeFormatted(n.Product), escapeFormatted(strings.ToLower(version))}
	for _, q := range n.Qualifiers {
		fields = append(fields, escapeFormatted(q))
	}
	for len(fields) < 11 {
		fields = append(fields, "*")
	}
	return formattedPrefix + strings.Join(fields, ":")
}

func escapeFormatted(s string) string {
	if s == "" {
		return "*"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
		default:
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
