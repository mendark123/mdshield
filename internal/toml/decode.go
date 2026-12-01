package toml

import (
	"encoding"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Unmarshal parses data and stores the result in the struct pointed to by v.
// Fields are matched by their `toml:"name"` tag. Keys that do not match any
// field are reported as errors (strict mode), so typos never pass silently.
// Fields absent from the document keep their current value, which lets
// callers pre-fill defaults.
func Unmarshal(data []byte, v any) error {
	m, err := Parse(data)
	if err != nil {
		return err
	}
	return Decode(m, v)
}

// DecodeFile reads and decodes a file, prefixing errors with its path.
func DecodeFile(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Decode stores a parsed document in the struct pointed to by v.
func Decode(m map[string]any, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("toml: Decode needs a non-nil pointer to a struct")
	}
	return decodeStruct(m, rv.Elem(), "")
}

var textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func decodeStruct(m map[string]any, rv reflect.Value, path string) error {
	fields := map[string]int{}
	t := rv.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := f.Tag.Get("toml")
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		fields[name] = i
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		idx, ok := fields[k]
		if !ok {
			return fmt.Errorf("unknown setting %q", join(path, k))
		}
		if err := decodeValue(m[k], rv.Field(idx), join(path, k)); err != nil {
			return err
		}
	}
	return nil
}

func typeName(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case int64:
		return "integer"
	case float64:
		return "float"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "table"
	}
	return fmt.Sprintf("%T", v)
}

func decodeValue(val any, rv reflect.Value, path string) error {
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			rv.Set(reflect.New(rv.Type().Elem()))
		}
		return decodeValue(val, rv.Elem(), path)
	}
	if rv.CanAddr() && rv.Addr().Type().Implements(textUnmarshaler) {
		var s string
		switch x := val.(type) {
		case string:
			s = x
		case int64:
			s = strconv.FormatInt(x, 10)
		default:
			return fmt.Errorf("%s: expected string, got %s", path, typeName(val))
		}
		if err := rv.Addr().Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(s)); err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		return nil
	}
	switch rv.Kind() {
	case reflect.String:
		switch x := val.(type) {
		case string:
			rv.SetString(x)
		case int64: // lenient: ports may be written as numbers
			rv.SetString(strconv.FormatInt(x, 10))
		default:
			return fmt.Errorf("%s: expected string, got %s", path, typeName(val))
		}
	case reflect.Bool:
		b, ok := val.(bool)
		if !ok {
			return fmt.Errorf("%s: expected true/false, got %s", path, typeName(val))
		}
		rv.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, ok := val.(int64)
		if !ok {
			return fmt.Errorf("%s: expected integer, got %s", path, typeName(val))
		}
		if rv.OverflowInt(n) {
			return fmt.Errorf("%s: value %d out of range", path, n)
		}
		rv.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, ok := val.(int64)
		if !ok || n < 0 || rv.OverflowUint(uint64(n)) {
			return fmt.Errorf("%s: expected non-negative integer in range", path)
		}
		rv.SetUint(uint64(n))
	case reflect.Float32, reflect.Float64:
		switch x := val.(type) {
		case float64:
			rv.SetFloat(x)
		case int64:
			rv.SetFloat(float64(x))
		default:
			return fmt.Errorf("%s: expected number, got %s", path, typeName(val))
		}
	case reflect.Slice:
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array, got %s", path, typeName(val))
		}
		out := reflect.MakeSlice(rv.Type(), len(arr), len(arr))
		for i, item := range arr {
			if err := decodeValue(item, out.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		rv.Set(out)
	case reflect.Struct:
		tbl, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected table, got %s", path, typeName(val))
		}
		return decodeStruct(tbl, rv, path)
	case reflect.Map:
		tbl, ok := val.(map[string]any)
		if !ok || rv.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("%s: expected table, got %s", path, typeName(val))
		}
		if rv.IsNil() {
			rv.Set(reflect.MakeMap(rv.Type()))
		}
		for k, item := range tbl {
			ev := reflect.New(rv.Type().Elem()).Elem()
			if err := decodeValue(item, ev, join(path, k)); err != nil {
				return err
			}
			rv.SetMapIndex(reflect.ValueOf(k), ev)
		}
	case reflect.Interface:
		rv.Set(reflect.ValueOf(val))
	default:
		return fmt.Errorf("%s: unsupported field type %s", path, rv.Type())
	}
	return nil
}
