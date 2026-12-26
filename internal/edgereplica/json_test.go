package edgereplica

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// Compare acceptance and decoded values with the frozen pre-optimization
// implementation. The production decoder must preserve the complete contract,
// including escaped names, integer spelling and nullable pointer fields.
func FuzzStrictJSONEquivalent(f *testing.F) {
	fixture := sendingFixture(f)
	payload, err := json.Marshal(fixture.p)
	if err != nil {
		f.Fatal(err)
	}
	for root, raw := range [][]byte{payload, fixture.wire(f)} {
		f.Add(root == 1, raw)
		for _, bad := range [][]byte{nil, []byte(`null`), []byte(`{}`), []byte(`[]`), []byte(`true`), []byte(`{"payload":{`)} {
			f.Add(root == 1, bad)
		}
		f.Add(root == 1, append(bytes.Clone(raw), []byte(` {}`)...))
		f.Add(root == 1, append(bytes.Clone(raw), 255))
		f.Add(root == 1, append([]byte(`{"unknown":null,`), raw[1:]...))
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			f.Fatal("fixture object")
		}
		for name, value := range fields {
			key, _ := json.Marshal(name)
			duplicate := append(bytes.Clone(raw[:len(raw)-1]), ',')
			duplicate = append(duplicate, key...)
			duplicate = append(duplicate, ':')
			duplicate = append(duplicate, value...)
			f.Add(root == 1, append(duplicate, '}'))
			delete(fields, name)
			missing, _ := json.Marshal(fields)
			f.Add(root == 1, missing)
			fields[name] = value
		}
		for _, change := range [][2]string{
			{`"id":1`, `"id":1.0`},
			{`"id":1`, `"id":1e0`},
			{`"id":1`, `"id":9223372036854775808`},
			{`"id":1`, `"id":-0`},
			{`"id":1`, `"\u0069d":1`},
			{`"id":1`, `"id":1,"\u0069d":1`},
			{`"name":"group-one"`, `"name":"\ud800"`},
			{`"groups":`, `"Groups":`},
		} {
			if bytes.Contains(raw, []byte(change[0])) {
				f.Add(root == 1, bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1))
			}
		}
	}
	f.Fuzz(func(t *testing.T, envelope bool, raw []byte) {
		if len(raw) > MaxBytes {
			t.Skip("outside wire byte limit")
		}
		var actual, legacy, reference any
		if envelope {
			actual, legacy, reference = &Envelope{}, &Envelope{}, &Envelope{}
		} else {
			actual, legacy, reference = &Payload{}, &Payload{}, &Payload{}
		}
		got, want := strictJSON(raw, actual), referenceStrictJSON(raw, reference)
		if (got == nil) != (want == nil) {
			t.Fatalf("decoder acceptance changed: current=%v reference=%v", got, want)
		}
		if got == nil && !reflect.DeepEqual(actual, reference) {
			t.Fatal("decoded wire value changed")
		}
		old := legacyStrictJSON(raw, legacy)
		if (old == nil) != (want == nil) || old == nil && !reflect.DeepEqual(legacy, reference) {
			t.Fatal("fallback decoder behavior changed")
		}
	})
}
