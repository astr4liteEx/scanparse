package jsonobj

import "testing"

func TestParseKeepsOrderAndFirstDuplicatePosition(t *testing.T) {
	v, err := Parse([]byte(`{"kind":"x","a":1,"b":[true,null,"s"],"a":2}`))
	if err != nil {
		t.Fatal(err)
	}
	o, ok := v.(*Object)
	if !ok {
		t.Fatalf("not an object: %T", v)
	}
	want := `{"kind":"x","a":2,"b":[true,null,"s"]}`
	if got := string(Append(nil, o)); got != want {
		t.Fatalf("Append = %s, want %s", got, want)
	}
}

func TestParseRefusesTrailingAndNonObject(t *testing.T) {
	if _, err := Parse([]byte(`{} {}`)); err == nil {
		t.Fatal("trailing value accepted")
	}
	if _, err := ParseObject([]byte(`[1]`)); err == nil || err.Error() != "not a JSON object" {
		t.Fatalf("array = %v", err)
	}
}

func TestEqualObjectsIgnoreOrderAndNumbersKeepTheirForm(t *testing.T) {
	a, err := Parse([]byte(`{"a":1,"b":{"x":"y"}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(`{"b":{"x":"y"},"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !Equal(a, b) {
		t.Fatal("objects differing only in order are not equal")
	}
	c, _ := Parse([]byte(`{"a":1.0,"b":{"x":"y"}}`))
	if Equal(a, c) {
		t.Fatal("1 and 1.0 compare equal")
	}
}

func TestAsUintOnlyAcceptsIntegerForms(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want uint64
		ok   bool
	}{
		{"1", 1, true}, {"0", 0, true}, {"65535", 65535, true},
		{"1.0", 0, false}, {"1e2", 0, false}, {"-1", 0, false},
	} {
		v, err := Parse([]byte(tt.raw))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := AsUint(v)
		if got != tt.want || ok != tt.ok {
			t.Errorf("AsUint(%s) = %d, %v; want %d, %v", tt.raw, got, ok, tt.want, tt.ok)
		}
	}
}
