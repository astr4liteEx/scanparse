package stream

import (
	"bufio"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
)

func items(t *testing.T, input string, max int) []string {
	t.Helper()
	r := NewReaderMax(bufio.NewReader(strings.NewReader(input)), max)
	var out []string
	for {
		line, err := r.Next()
		if err != nil {
			return out
		}
		if line.Reason != "" {
			out = append(out, itoa(line.Number)+"!"+line.Reason)
			continue
		}
		out = append(out, itoa(line.Number)+":"+string(line.Raw))
	}
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestReadsRecordsWithTheirLineNumbersAndRawBytes(t *testing.T) {
	got := items(t, "{\"a\":\"\\u00e9\"}\r\n\n  \n[1]\n{\"b\":2}", 100)
	want := []string{"1:{\"a\":\"\\u00e9\"}", "4!not a JSON object", "5:{\"b\":2}"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReportsInvalidJSONAndLongLinesAndReadsOn(t *testing.T) {
	got := items(t, "{nope\n"+`{"a":"`+strings.Repeat("x", 50)+`"}`+"\n{\"b\":1}\n", 20)
	if len(got) != 3 || !strings.HasPrefix(got[0], "1!invalid JSON") || !strings.HasPrefix(got[1], "2!line longer") || got[2] != "3:{\"b\":1}" {
		t.Fatalf("got %q", got)
	}
}

func resultLine(t *testing.T, body string) *jsonobj.Object {
	t.Helper()
	o, err := jsonobj.ParseObject([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestCheckAcceptsAResultAndNamesWhatIsMissing(t *testing.T) {
	good := `{"kind":"nessus-result","schema_version":1,"scan":{"file":"f"},"host":{"name":"h"},
		"port":22,"protocol":"tcp","svc_name":"ssh","severity":1,"plugin_id":22869,
		"plugin_name":"n","plugin_family":"f","elements":{"cve":["A"]}}`
	if _, err := Check(resultLine(t, good)); err != nil {
		t.Fatalf("good result: %v", err)
	}
	for _, tt := range []struct{ body, want string }{
		{`{"kind":"nessus-result"}`, "no schema_version"},
		{`{"kind":"nessus-result","schema_version":2}`, "schema_version 2 is newer"},
		{`{"kind":"nessus-result","schema_version":1}`, "no valid plugin_id"},
		{`{"kind":"nessus-result","schema_version":1,"plugin_id":1}`, "no valid port"},
		{`{"kind":"nessus-result","schema_version":1,"plugin_id":1,"port":70000}`, "no valid port"},
	} {
		_, err := Check(resultLine(t, tt.body))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.body, err, tt.want)
		}
	}
}

func TestResultOutputAndNumbers(t *testing.T) {
	r, err := Check(resultLine(t, `{"kind":"nessus-result","schema_version":1,"scan":{"file":"f"},
		"host":{"name":"h"},"port":443,"protocol":"tcp","svc_name":"www","severity":3,
		"plugin_id":57582,"plugin_name":"n","plugin_family":"f","elements":{},
		"plugin_output":"out"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Port() != 443 || r.Severity() != 3 || r.PluginID() != 57582 {
		t.Fatalf("numbers = %d %d %d", r.Port(), r.Severity(), r.PluginID())
	}
	if out, ok := r.Output(); !ok || out != "out" {
		t.Fatalf("output = %q, %v", out, ok)
	}
}
