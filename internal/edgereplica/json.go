package edgereplica

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strconv"
	"unicode/utf8"
)

// Go 1.26 fallback, also exercised alongside the fast decoder by differential tests.
// Read one value directly into its exact wire type. Unlike Unmarshal this rejects
// duplicate/omitted members, null arrays/scalars and case-insensitive field names.
// Nesting is bounded by the schema, not by attacker-controlled generic objects.
func legacyStrictJSON(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := legacyReadValue(d, reflect.ValueOf(dst).Elem()); err != nil {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	return nil
}

var rawType = reflect.TypeFor[json.RawMessage]()

// The wire roots have a finite, nonrecursive schema. Build field lookups
// once from those types, never from incoming JSON or caller-supplied types.
// Readers only consult this immutable table; per-object presence stays local.
var wireFields = func() map[reflect.Type]map[string]int {
	fields := make(map[reflect.Type]map[string]int)
	var visit func(reflect.Type)
	visit = func(t reflect.Type) {
		if t == rawType {
			return
		}
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice:
			visit(t.Elem())
		case reflect.Struct:
			if t.NumField() > 64 {
				panic("edge wire object exceeds presence mask")
			}
			if _, exists := fields[t]; exists {
				return
			}
			members := make(map[string]int, t.NumField())
			fields[t] = members
			for i := 0; i < t.NumField(); i++ {
				field := t.Field(i)
				members[field.Tag.Get("json")] = i
				visit(field.Type)
			}
		}
	}
	visit(reflect.TypeFor[Envelope]())
	visit(reflect.TypeFor[Payload]())
	visit(reflect.TypeFor[v1Payload]())
	return fields
}()

func legacyReadValue(d *json.Decoder, v reflect.Value) error {
	if v.Type() == rawType {
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return errInvalid
		}
		v.SetBytes(raw)
		return nil
	}
	tok, err := d.Token()
	if err != nil {
		return errInvalid
	}
	return legacyAssignValue(d, v, tok)
}
func legacyAssignValue(d *json.Decoder, v reflect.Value, tok any) error {
	if v.Kind() == reflect.Pointer {
		if tok == nil {
			return nil
		}
		v.Set(reflect.New(v.Type().Elem()))
		return legacyAssignValue(d, v.Elem(), tok)
	}
	switch v.Kind() {
	case reflect.Struct:
		if tok != json.Delim('{') {
			return errInvalid
		}
		var seen uint64
		fields := wireFields[v.Type()]
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return errInvalid
			}
			name, ok := key.(string)
			if !ok {
				return errInvalid
			}
			found, known := fields[name]
			if !known || seen&(uint64(1)<<found) != 0 {
				return errInvalid
			}
			seen |= uint64(1) << found
			if err := legacyReadValue(d, v.Field(found)); err != nil {
				return err
			}
		}
		if seen != (uint64(1)<<v.NumField())-1 {
			return errInvalid
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errInvalid
		}
	case reflect.Slice:
		if tok != json.Delim('[') {
			return errInvalid
		}
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		} else {
			v.Clear()
			v.SetLen(0)
		}
		for d.More() {
			if v.Len() >= MaxRecords {
				return errInvalid
			}
			v.Grow(1)
			v.SetLen(v.Len() + 1)
			v.Index(v.Len() - 1).SetZero()
			if err := legacyReadValue(d, v.Index(v.Len()-1)); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errInvalid
		}
	case reflect.String:
		s, ok := tok.(string)
		if !ok {
			return errInvalid
		}
		v.SetString(s)
	case reflect.Bool:
		b, ok := tok.(bool)
		if !ok {
			return errInvalid
		}
		v.SetBool(b)
	case reflect.Int, reflect.Int64:
		n, ok := tok.(json.Number)
		if !ok {
			return errInvalid
		}
		value, err := strconv.ParseInt(string(n), 10, v.Type().Bits())
		if err != nil {
			return errInvalid
		}
		v.SetInt(value)
	case reflect.Uint64:
		n, ok := tok.(json.Number)
		if !ok {
			return errInvalid
		}
		value, err := strconv.ParseUint(string(n), 10, 64)
		if err != nil {
			return errInvalid
		}
		v.SetUint(value)
	default:
		return errInvalid
	}
	return nil
}
