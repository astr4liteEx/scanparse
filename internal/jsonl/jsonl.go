// Package jsonl writes JSON values with serde_json's member order and string
// escaping, so records are byte-identical to the Rust version's.
package jsonl

import "strconv"

const hex = "0123456789abcdef"

// AppendString appends s as a JSON string. It writes valid UTF-8 as it is and
// uses the same short escapes and \u00xx forms as serde_json.
func AppendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	from := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		dst = append(dst, s[from:i]...)
		from = i + 1
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\t':
			dst = append(dst, '\\', 't')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\r':
			dst = append(dst, '\\', 'r')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		}
	}
	return append(append(dst, s[from:]...), '"')
}

// AppendKey appends a member name and its colon.
func AppendKey(dst []byte, key string) []byte {
	dst = AppendString(dst, key)
	return append(dst, ':')
}

// AppendUint appends an unsigned integer.
func AppendUint(dst []byte, n uint64) []byte { return strconv.AppendUint(dst, n, 10) }
