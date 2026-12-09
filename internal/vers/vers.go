// Package vers compares version numbers, and says so when two cannot be
// compared: a wrong order would turn into a wrong verdict about a host.
package vers

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	number = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+)*)(.*)$`)
	// suffix is what may follow the numbers: a word and a number, as in
	// rc1, p1, u202, h6 or _202, or a letter alone, as in OpenSSL's 1.1.1w.
	suffix = regexp.MustCompile(`^([a-z]*)[-._]?(\d*)$`)
	// distro is a distribution's own part of a package version.
	distro = regexp.MustCompile(`(?i)^(?:\d+:)?(.+?)-(?:.*(?:ubuntu|deb\d|\.el\d|\.fc\d|amzn|\.sles?\d|suse|\.mga\d).*)$`)
)

// Compare orders two versions: -1, 0 or 1 for a before, the same as, or
// after b. It is not ok when the order is not known: one number is only the
// start of the other (11 and 11.11, where 11 may be a release's name), the
// numbers agree and the rest has no known order, or either is no number at
// all.
func Compare(a, b string) (order int, ok bool) {
	an, as, aok := split(a)
	bn, bs, bok := split(b)
	if !aok || !bok {
		return 0, false
	}
	shared := min(len(an), len(bn))
	for i := range shared {
		if c := compareNumbers(an[i], bn[i]); c != 0 {
			return c, true
		}
	}
	// 2.4.58 and 2.4.58.0, as Windows writes it, are the same version.
	for _, n := range slices.Concat(an[shared:], bn[shared:]) {
		if n != "" {
			return 0, false
		}
	}
	return compareSuffixes(as, bs)
}

// Equal reports whether two versions are known to be the same.
func Equal(a, b string) bool {
	order, ok := Compare(a, b)
	return strings.EqualFold(a, b) && a != "" || ok && order == 0
}

// split returns the leading numbers, without their leading zeros, and what
// follows them.
func split(v string) ([]string, string, bool) {
	m := number.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil, "", false
	}
	nums := strings.Split(m[1], ".")
	for i, n := range nums {
		nums[i] = strings.TrimLeft(n, "0")
	}
	return nums, strings.ToLower(strings.Trim(m[2], "-._+~ ")), true
}

// compareNumbers orders decimal numbers of any length without leading zeros.
func compareNumbers(a, b string) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

// Where a suffix puts a version next to the same numbers without one.
const (
	before = iota - 1
	same
	after
)

func compareSuffixes(a, b string) (int, bool) {
	if a == b {
		return 0, true
	}
	aw, an, ap, aok := readSuffix(a)
	bw, bn, bp, bok := readSuffix(b)
	switch {
	case !aok || !bok:
		return 0, false
	case ap != bp:
		return cmp.Compare(ap, bp), true
	case ap == same:
		return 0, true
	case aw == bw:
		return cmp.Compare(an, bn), true
	case len(aw) == 1 && len(bw) == 1 && an == 0 && bn == 0:
		return cmp.Compare(aw, bw), true
	}
	return 0, false
}

func readSuffix(s string) (word string, n, place int, ok bool) {
	m := suffix.FindStringSubmatch(s)
	if m == nil {
		return "", 0, 0, false
	}
	word = m[1]
	if m[2] != "" {
		var err error
		if n, err = strconv.Atoi(m[2]); err != nil {
			return "", 0, 0, false
		}
	}
	switch word {
	case "final", "ga", "release":
		return word, n, same, true
	case "alpha", "beta", "rc", "cr", "m", "dev", "pre", "preview", "snapshot", "ea":
		return word, n, before, true
	case "a", "b":
		// 1.0b2 is a beta; OpenSSL's 1.1.1b is a fix release.
		if n > 0 {
			return word, n, before, true
		}
	case "":
		if s == "" {
			return "", 0, same, true
		}
	}
	return word, n, after, true
}

// Upstream is a distribution package's version without the distribution's
// part: 5.0.51a for 5.0.51a-3ubuntu5. It is not ok for any other version.
func Upstream(v string) (string, bool) {
	m := distro.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	return m[1], true
}
