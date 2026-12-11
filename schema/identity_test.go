package schema_test

// S26/U2: scanparse's lossless schemas keep their historical nessie `$id`
// namespace and their kind names. This test fails if either drifts.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNessusSchemasKeepTheirHistoricalIdentity(t *testing.T) {
	files, err := filepath.Glob("*.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no schema files found")
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var node map[string]any
			if err := json.Unmarshal(raw, &node); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			kind := strings.TrimSuffix(file, ".schema.json")
			wantID := "https://github.com/astr4liteEx/nessie/schema/" + file
			if id, _ := node["$id"].(string); id != wantID {
				t.Errorf("$id = %q, want the historical %q", id, wantID)
			}
			if title, _ := node["title"].(string); !strings.HasPrefix(title, "scanparse ") {
				t.Errorf("title = %q, want a scanparse title", title)
			}
			props, _ := node["properties"].(map[string]any)
			kindProp, _ := props["kind"].(map[string]any)
			if got, _ := kindProp["const"].(string); got != kind {
				t.Errorf("kind const = %q, want %q", got, kind)
			}
			versionProp, _ := props["schema_version"].(map[string]any)
			if got, _ := versionProp["const"].(float64); got != 1 {
				t.Errorf("schema_version const = %v, want 1", versionProp["const"])
			}
		})
	}
}
