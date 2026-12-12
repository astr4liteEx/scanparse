package pack

import (
	"strconv"
	"strings"
)

// pointerSteps splits an RFC 6901 pointer into unescaped members.
func pointerSteps(path string) []string {
	if path == "" {
		return nil
	}
	steps := strings.Split(path[1:], "/")
	for i, step := range steps {
		step = strings.ReplaceAll(step, "~1", "/")
		step = strings.ReplaceAll(step, "~0", "~")
		steps[i] = step
	}
	return steps
}

// resolvePointer returns the values a pointer names. A "*" step expands an
// array; without it a final array yields the array itself, not its elements.
func resolvePointer(root any, path string) []any {
	values := []any{root}
	for _, step := range pointerSteps(path) {
		var next []any
		for _, value := range values {
			switch node := value.(type) {
			case map[string]any:
				if step == "*" {
					for _, key := range sortedKeys(node) {
						next = append(next, node[key])
					}
					continue
				}
				if v, ok := node[step]; ok {
					next = append(next, v)
				}
			case []any:
				if step == "*" {
					next = append(next, node...)
					continue
				}
				i, err := strconv.Atoi(step)
				if err == nil && i >= 0 && i < len(node) {
					next = append(next, node[i])
				}
			}
		}
		values = next
	}
	return values
}

// selectPointer returns the record objects a rule's foreach names. An array
// of objects yields each element; a single object yields itself.
func selectPointer(root any, path string) []any {
	var out []any
	for _, v := range resolvePointer(root, path) {
		if arr, ok := v.([]any); ok {
			for _, item := range arr {
				if _, ok := item.(map[string]any); ok {
					out = append(out, item)
				}
			}
			continue
		}
		if _, ok := v.(map[string]any); ok {
			out = append(out, v)
		}
	}
	return out
}
