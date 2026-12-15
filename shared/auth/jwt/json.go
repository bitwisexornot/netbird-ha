// json.go|shared/auth/jwt/json.go|rev 1.0.0

package jwt

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// strictObject rejects duplicate names before any claim or key can be selected.
// encoding/json otherwise silently keeps the last occurrence. Decoding names
// first also detects equivalent escaped spellings.
func strictObject(raw []byte) (map[string]any, bool) {
	return decodeObject(raw, false)
}

// DecodeConfigJSON checks one complete service or enrollment document before
// binding it to a typed destination. A repeated outer object would otherwise
// let the decoder replace or merge an already verified profile.
func DecodeConfigJSON(r io.Reader, dst any) error {
	const maxConfigSize = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(r, maxConfigSize+1))
	if err != nil || len(raw) > maxConfigSize {
		return ErrProfile
	}
	if _, ok := decodeObject(raw, true); !ok {
		return ErrProfile
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return ErrProfile
	}
	return nil
}

// encoding/json uses Unicode simple folding for struct fields. Reject two
// spellings of the same name, including non-ASCII aliases of ASCII letters.
func folded(r rune) rune {
	lowest := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		lowest = min(lowest, next)
	}
	return lowest
}

func decodeObject(raw []byte, config bool) (map[string]any, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, ok := readValue(d, 0, config)
	if !ok {
		return nil, false
	}
	obj, object := value.(map[string]any)
	_, err := d.Token()
	return obj, object && err == io.EOF
}

func readValue(d *json.Decoder, depth int, config bool) (any, bool) {
	if depth > 16 || !config && depth > 3 {
		return nil, false
	}
	token, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch token {
	case json.Delim('{'):
		obj := make(map[string]any)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if !ok || err != nil || strings.ContainsRune(name, utf8.RuneError) {
				return nil, false
			}
			if config {
				name = strings.Map(folded, name)
			}
			if _, exists := obj[name]; exists {
				return nil, false
			}
			v, ok := readValue(d, depth+1, config)
			if !ok {
				return nil, false
			}
			obj[name] = v
		}
		end, err := d.Token()
		return obj, err == nil && end == json.Delim('}')
	case json.Delim('['):
		values := make([]any, 0)
		for d.More() {
			if !config && len(values) == 256 {
				return nil, false
			}
			v, ok := readValue(d, depth+1, config)
			if !ok {
				return nil, false
			}
			values = append(values, v)
		}
		end, err := d.Token()
		return values, err == nil && end == json.Delim(']')
	default:
		// Reject lossy decoding of unmatched UTF-16 surrogate escapes.
		s, _ := token.(string)
		return token, !strings.ContainsRune(s, utf8.RuneError)
	}
}
