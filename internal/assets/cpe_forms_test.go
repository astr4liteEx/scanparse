package assets

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type cpeForm struct {
	Input string `json:"input"`
	OK    bool   `json:"ok"`
	Key   string `json:"key"`
}

// TestCPEFormTable runs the shared CPE form table through the scanparse
// product rule: only a specific part/vendor/product is one product.
func TestCPEFormTable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cpe", "forms.json"))
	if err != nil {
		t.Fatalf("read form table: %v", err)
	}
	var cases []cpeForm
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("decode form table: %v", err)
	}
	for _, tc := range cases {
		name, ok := oneProduct([]string{tc.Input})
		if ok != tc.OK {
			t.Errorf("oneProduct(%q) ok = %v, want %v", tc.Input, ok, tc.OK)
			continue
		}
		if ok && name.Key() != tc.Key {
			t.Errorf("oneProduct(%q) key = %q, want %q", tc.Input, name.Key(), tc.Key)
		}
	}
}
