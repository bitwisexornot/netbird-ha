// publication_test.go|shared/auth/jwt/publication_test.go|rev 1.0.0

package jwt

import (
	"crypto/elliptic"
	"encoding/base64"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPublicationEnvelope(t *testing.T) {
	_, k := signer(t, "a")
	body := publication(t, k)
	for name, value := range map[string]string{
		"Version": "2", "Issuer": issuer + "/", "Purpose": "enc", "Epoch": "01", "SHA256": strings.Repeat("0", 64),
	} {
		t.Run(name, func(t *testing.T) {
			field := "X-WAVE-JWKS-" + name
			for _, mode := range []string{"missing", "duplicate", "mismatch"} {
				h := headers(body, 1)
				switch mode {
				case "missing":
					h.Del(field)
				case "duplicate":
					h.Add(field, h.Get(field))
				case "mismatch":
					h.Set(field, value)
				}
				if _, err := parsePublication(h, body, issuer); err != ErrPublication {
					t.Errorf("accepted %s field", mode)
				}
			}
		})
	}
	for _, bad := range []string{"0", "-1", "+1", "1 ", "1, 1", "9223372036854775808"} {
		h := headers(body, 1)
		h.Set("X-WAVE-JWKS-Epoch", bad)
		if _, err := parsePublication(h, body, issuer); err != ErrPublication {
			t.Fatal("accepted invalid epoch")
		}
	}
	h := headers(body, 1)
	h.Set("X-WAVE-JWKS-SHA256", strings.ToUpper(h.Get("X-WAVE-JWKS-SHA256")))
	if _, err := parsePublication(h, body, issuer); err != ErrPublication {
		t.Fatal("accepted uppercase digest")
	}
	withoutLF := body[:len(body)-1]
	if _, err := parsePublication(headers(withoutLF, 1), withoutLF, issuer); err != ErrPublication {
		t.Fatal("accepted body without final LF")
	}
	if _, err := parsePublication(headers(withoutLF, 1), body, issuer); err != ErrPublication {
		t.Fatal("digest omitted LF")
	}
}

func TestPublicationRejectInvalidKeys(t *testing.T) {
	_, a := signer(t, "a")
	_, b := signer(t, "b")
	verify := func(t *testing.T, body []byte) {
		t.Helper()
		if _, err := parsePublication(headers(body, 1), body, issuer); err != ErrPublication {
			t.Fatal("accepted invalid publication")
		}
	}
	for field, value := range map[string]string{
		"kid": "", "use": "enc", "alg": "ES384", "crv": "P-384", "kty": "RSA",
		"x": a["x"] + "=", "y": "AQ", "d": "private", "x5c": "chain", "url": "https://invalid.example",
	} {
		t.Run(field, func(t *testing.T) {
			k := maps.Clone(a)
			k[field] = value
			verify(t, publication(t, k))
		})
	}
	bad := maps.Clone(a)
	bad["x"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	bad["y"] = bad["x"]
	verify(t, publication(t, bad))
	for _, kid := range []string{strings.Repeat("x", 257), "a b", "a\x00"} {
		k := maps.Clone(a)
		k["kid"] = kid
		verify(t, publication(t, k))
	}
	verify(t, publication(t, a, a))
	verify(t, publication(t, b, a))
	verify(t, []byte("{\"keys\":[]}\n"))
	verify(t, []byte("{\"keys\":[\n"))
	body := publication(t, a)
	verify(t, []byte(`{"keys":[],`+string(body[1:])))
	verify(t, []byte(`{"field":1,`+string(body[1:])))
	verify(t, []byte(strings.Replace(string(body), `"kid":"a"`, `"kid":"a","kid":"a"`, 1)))
	verify(t, append([]byte(strings.Repeat(" ", maxPublicationBytes)), body...))
}

func TestPublicationLeadingZeroCoordinate(t *testing.T) {
	_, a := signer(t, "first")
	compressed := make([]byte, 33)
	compressed[0] = 2
	for i := range 256 {
		compressed[32] = byte(i)
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), compressed)
		if x == nil {
			continue
		}
		a["x"] = base64.RawURLEncoding.EncodeToString(x.FillBytes(make([]byte, 32)))
		a["y"] = base64.RawURLEncoding.EncodeToString(y.FillBytes(make([]byte, 32)))
		body := publication(t, a)
		if _, err := parsePublication(headers(body, 1), body, issuer); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("cannot construct leading zero test fixture")
}

func TestEpochStateCorruption(t *testing.T) {
	f := setup(t, 0)
	path := f.store.(*fileEpochStore).path
	ctx := t.Context()
	first := strings.Repeat("0", 64)
	if err := f.store.AcceptEpoch(ctx, issuer, 20, first); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AcceptEpoch(ctx, "other", 21, first); err != ErrEpoch {
		t.Fatal("issuer drift accepted")
	}
	if err := os.WriteFile(path, []byte("not valid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AcceptEpoch(ctx, issuer, 21, first); err != ErrEpoch {
		t.Fatal("accepted corrupted high-water mark")
	}
}

func TestPublicationResponseControls(t *testing.T) {
	for _, item := range []struct {
		key    string
		values []string
		want   error
	}{
		{"Age", []string{"0"}, nil},
		{"Age", []string{"1"}, ErrPublication},
		{"Age", []string{"0", "0"}, ErrPublication},
		{"Set-Cookie", []string{"unexpected=1"}, ErrPublication},
		{"Location", []string{"/other"}, ErrPublication},
	} {
		t.Run(item.key, func(t *testing.T) {
			f := setup(t, 0)
			body := publication(t, f.key)
			f.serve(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range headers(body, 1) {
					w.Header()[k] = v
				}
				w.Header()[item.key] = item.values
				_, _ = w.Write(body)
			})
			if err := f.v.Refresh(t.Context()); err != item.want {
				t.Fatalf("refresh returned %v, want %v", err, item.want)
			}
		})
	}
}

func TestEpochDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("site enrollment uses Windows ACLs")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	store := NewFileEpochStore(filepath.Join(dir, "issuer.epoch"))
	if err := store.AcceptEpoch(t.Context(), issuer, 1, strings.Repeat("0", 64)); err != ErrEpoch {
		t.Fatal("accepted group-writable epoch state directory")
	}
}
