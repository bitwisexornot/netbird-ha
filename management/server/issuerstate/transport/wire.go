// wire.go|management/server/issuerstate/transport/wire.go|rev 2.1.0

// Package transport implements a single-use private HTTPS exchange. It must not
// share credentials, response keys or trust with the public login transport.
package transport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

var (
	ErrInvalid     = errors.New("invalid private exchange")
	ErrRefused     = errors.New("private exchange refused")
	ErrConflict    = errors.New("private history conflict")
	ErrUnavailable = errors.New("private exchange unavailable")
)

func Hash(fields ...string) string {
	h := sha256.New()
	var size [8]byte
	for _, v := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(v)))
		h.Write(size[:])
		_, _ = io.WriteString(h, v)
	}
	return hex.EncodeToString(h.Sum(nil))
}
func SHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func Digest(s string) bool {
	_, e := hex.DecodeString(s)
	return len(s) == 64 && e == nil && strings.ToLower(s) == s
}

// Decode checks member spelling, presence, duplicate keys, nullability and
// Unicode before decoding. Pointers permit explicit null. omitempty permits
// an absent key but never an alternate spelling. RawMessage defers shape
// checking to the action-specific decoder.
func Decode(raw []byte, dst any) error {
	v := reflect.ValueOf(dst)
	if len(raw) > 1<<20 || !utf8.Valid(raw) || v.Kind() != reflect.Pointer || v.IsNil() {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !walk(d, v.Elem().Type(), 0) {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	fresh := reflect.New(v.Elem().Type())
	if json.Unmarshal(raw, fresh.Interface()) != nil {
		return ErrInvalid
	}
	v.Elem().Set(fresh.Elem())
	return nil
}

type field struct {
	typ      reflect.Type
	required bool
}

func fields(t reflect.Type, m map[string]field) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, opt, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			fields(f.Type, m)
			continue
		}
		if !f.IsExported() || name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		m[name] = field{f.Type, !strings.Contains(opt, "omitempty")}
	}
}
func walk(d *json.Decoder, t reflect.Type, depth int) bool {
	if depth > 20 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	if t == reflect.TypeFor[json.RawMessage]() || (t != nil && t.Kind() == reflect.Interface) {
		t = nil
	}
	if tok == nil {
		return t == nil || t.Kind() == reflect.Pointer
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch tok {
	case json.Delim('{'):
		var fm map[string]field
		if t != nil && t.Kind() == reflect.Struct {
			fm = map[string]field{}
			fields(t, fm)
		}
		seen := map[string]bool{}
		for d.More() {
			n, e := d.Token()
			name, ok := n.(string)
			if e != nil || !ok || seen[name] || strings.ContainsRune(name, utf8.RuneError) {
				return false
			}
			seen[name] = true
			f, known := fm[name]
			if fm != nil && !known {
				return false
			}
			if t != nil && t.Kind() == reflect.Map {
				f.typ = t.Elem()
			}
			if !walk(d, f.typ, depth+1) {
				return false
			}
		}
		for name, f := range fm {
			if f.required && !seen[name] {
				return false
			}
		}
		end, e := d.Token()
		return e == nil && end == json.Delim('}')
	case json.Delim('['):
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}
		for d.More() {
			if !walk(d, elem, depth+1) {
				return false
			}
		}
		end, e := d.Token()
		return e == nil && end == json.Delim(']')
	default:
		s, _ := tok.(string)
		if n, ok := tok.(json.Number); ok && n.String() == "-0" {
			return false
		}
		return !strings.ContainsRune(s, utf8.RuneError)
	}
}
