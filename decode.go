package fingerly

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// keySpec is what decodeObject checks for one struct type: every JSON key the
// struct declares, and which of them may hold null.
type keySpec struct {
	keys     []string
	nullable map[string]bool
}

var keySpecs sync.Map // reflect.Type to *keySpec

// specOf reads a struct type's JSON keys from its tags. A key whose field is a
// pointer, slice or map may hold null; any other key may not.
func specOf(t reflect.Type) *keySpec {
	if cached, ok := keySpecs.Load(t); ok {
		return cached.(*keySpec)
	}
	spec := &keySpec{nullable: map[string]bool{}}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !field.IsExported() || name == "" || name == "-" {
			continue
		}
		spec.keys = append(spec.keys, name)
		switch field.Type.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
			spec.nullable[name] = true
		}
	}
	actual, _ := keySpecs.LoadOrStore(t, spec)
	return actual.(*keySpec)
}

// decodeObject decodes one JSON object into v, a pointer to a struct type with
// no UnmarshalJSON of its own, after checking that the object carries every
// key the struct declares and that only a key the struct can leave nil holds
// null. Keys the struct does not declare are ignored here; the event keeps
// them in its Raw.
func decodeObject(data []byte, v any, name string) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if keys == nil {
		return fmt.Errorf("%s is null", name)
	}
	spec := specOf(reflect.TypeOf(v).Elem())
	for _, key := range spec.keys {
		raw, present := keys[key]
		if !present {
			return fmt.Errorf("%s has no %q key", name, key)
		}
		if !spec.nullable[key] && isNull(raw) {
			return fmt.Errorf("%s.%s is null", name, key)
		}
	}
	return json.Unmarshal(data, v)
}

// isNull reports whether a raw JSON value is the literal null.
func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// keep copies bytes the decoder may reuse, for a Raw field.
func keep(data []byte) json.RawMessage {
	return append(json.RawMessage(nil), data...)
}
