package jsonobj

import "github.com/astr4liteEx/scanparse/internal/jsonl"

// Append writes v as compact JSON, with serde_json's member order and string
// escaping, and returns the extended buffer.
func Append(dst []byte, v Value) []byte {
	switch x := v.(type) {
	case nil:
		return append(dst, "null"...)
	case Null:
		return append(dst, "null"...)
	case Bool:
		if x {
			return append(dst, "true"...)
		}
		return append(dst, "false"...)
	case String:
		return jsonl.AppendString(dst, string(x))
	case Number:
		return append(dst, string(x)...)
	case Array:
		dst = append(dst, '[')
		for i, e := range x {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = Append(dst, e)
		}
		return append(dst, ']')
	case *Object:
		dst = append(dst, '{')
		for i := range x.Members {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = jsonl.AppendKey(dst, x.Members[i].Key)
			dst = Append(dst, x.Members[i].Value)
		}
		return append(dst, '}')
	default:
		return append(dst, "null"...)
	}
}

// Size is the length of v written compactly.
func Size(v Value) int { return len(Append(nil, v)) }
