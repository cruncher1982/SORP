package sorp

import (
	"bytes"
	"encoding/json"
	"sort"
)

// Minimal deterministic JSON canonicalization (good enough for v0 demo).
// For strict JCS compliance, swap this with a JCS library later.
func CanonicalJSON(v any) ([]byte, error) {
	// Marshal into generic map/slice then re-emit with sorted keys.
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var x any
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	buf := &bytes.Buffer{}
	if err := emit(buf, x); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func emit(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := emit(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := emit(buf, t[i]); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}
