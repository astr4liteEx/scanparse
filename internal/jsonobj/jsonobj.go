// Package jsonobj is an ordered JSON value model. The Rust version uses
// serde_json with preserve_order: records keep the member order they arrived
// in, and a repeated member keeps its first position with its last value.
// Items, merge and diff need that order to reproduce the Rust byte for byte.
package jsonobj

import (
	"strconv"
	"strings"
)

// Value is a JSON value. The concrete types are Null, Bool, String, Number,
// *Object and Array.
type Value interface{ isValue() }

// Null is JSON null.
type Null struct{}

// Bool is JSON true or false.
type Bool bool

// String is a JSON string.
type String string

// Number is a JSON number, kept as it was written.
type Number string

// Array is a JSON array.
type Array []Value

// Member is one object member, in order.
type Member struct {
	Key   string
	Value Value
}

// Object is a JSON object whose members keep their insertion order.
type Object struct {
	Members []Member
}

func (Null) isValue()    {}
func (Bool) isValue()    {}
func (String) isValue()  {}
func (Number) isValue()  {}
func (Array) isValue()   {}
func (*Object) isValue() {}

// New returns an empty object.
func New() *Object { return &Object{} }

// Of returns an object with the given members, in order.
func Of(members ...Member) *Object { return &Object{Members: members} }

// Str builds a String value.
func Str(s string) String { return String(s) }

// Uint builds a Number from an unsigned integer.
func Uint(n uint64) Number { return Number(strconv.FormatUint(n, 10)) }

// Int builds a Number from a signed integer.
func Int(n int64) Number { return Number(strconv.FormatInt(n, 10)) }

// Get returns the member called key.
func (o *Object) Get(key string) (Value, bool) {
	if o == nil {
		return nil, false
	}
	for i := range o.Members {
		if o.Members[i].Key == key {
			return o.Members[i].Value, true
		}
	}
	return nil, false
}

// Set inserts or replaces a member. A replacement keeps the first position,
// as serde_json's preserve_order map does.
func (o *Object) Set(key string, v Value) {
	for i := range o.Members {
		if o.Members[i].Key == key {
			o.Members[i].Value = v
			return
		}
	}
	o.Members = append(o.Members, Member{Key: key, Value: v})
}

// Delete removes a member, if present.
func (o *Object) Delete(key string) {
	for i := range o.Members {
		if o.Members[i].Key == key {
			o.Members = append(o.Members[:i], o.Members[i+1:]...)
			return
		}
	}
}

// AsString returns the value of a string, and whether it is one.
func AsString(v Value) (string, bool) {
	s, ok := v.(String)
	return string(s), ok
}

// AsObject returns the object, and whether the value is one.
func AsObject(v Value) (*Object, bool) {
	o, ok := v.(*Object)
	return o, ok
}

// AsArray returns the array, and whether the value is one.
func AsArray(v Value) (Array, bool) {
	a, ok := v.(Array)
	return a, ok
}

// AsUint reads an unsigned integer. Fractional or exponent forms are not
// integers to serde_json's as_u64, so they are not integers here either.
func AsUint(v Value) (uint64, bool) {
	n, ok := v.(Number)
	if !ok {
		return 0, false
	}
	s := string(n)
	if s == "" || s[0] == '-' || strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	u, err := strconv.ParseUint(s, 10, 64)
	return u, err == nil
}

// Equal reports deep equality. Objects compare by member name and value,
// whatever their order, as serde_json's maps do; numbers compare by their
// written form, which is enough for the integer fields these records carry.
func Equal(a, b Value) bool {
	switch x := a.(type) {
	case Null:
		_, ok := b.(Null)
		return ok
	case Bool:
		y, ok := b.(Bool)
		return ok && x == y
	case String:
		y, ok := b.(String)
		return ok && x == y
	case Number:
		y, ok := b.(Number)
		return ok && x == y
	case Array:
		y, ok := b.(Array)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !Equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case *Object:
		y, ok := b.(*Object)
		if !ok || len(x.Members) != len(y.Members) {
			return false
		}
		for i := range x.Members {
			other, ok := y.Get(x.Members[i].Key)
			if !ok || !Equal(x.Members[i].Value, other) {
				return false
			}
		}
		return true
	}
	return false
}
