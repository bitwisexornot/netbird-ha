// publication.go|shared/auth/jwt/publication.go|rev 1.0.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxPublicationBytes = 128 << 10

var (
	ErrPublication = errors.New("signing key publication rejected")
	ErrUnavailable = errors.New("signing key publication unavailable")
)

// A snapshot is immutable once handed to the verifier.
type snapshot struct {
	keys    map[string]*ecdsa.PublicKey
	epoch   int64
	digest  string
	fetched time.Time
}

func (v *Verifier) fetch(ctx context.Context) (*snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.profile.JWKSURL, nil)
	if err != nil {
		return nil, ErrPublication
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-cache")
	start := v.now()
	res, err := v.client.Do(req)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, ErrUnavailable
		}
		return nil, ErrPublication
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, ErrUnavailable
	default:
		return nil, ErrPublication
	}
	h := res.Header
	// An intermediary must revalidate this direct request. Do not let a
	// previously cached response start a new local freshness interval.
	if len(h.Values("Age")) > 0 && single(h, "Age") != "0" ||
		len(h.Values("Set-Cookie")) > 0 || len(h.Values("Location")) > 0 {
		return nil, ErrPublication
	}
	kind, params, err := mime.ParseMediaType(single(h, "Content-Type"))
	if err != nil || kind != "application/json" || len(params) > 1 ||
		(len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8")) ||
		res.Uncompressed || len(h.Values("Content-Encoding")) != 0 || res.ContentLength > maxPublicationBytes {
		return nil, ErrPublication
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxPublicationBytes+1))
	if err != nil || len(res.Trailer) > 0 {
		return nil, ErrPublication
	}
	s, err := parsePublication(h, b, v.profile.Issuer)
	if err != nil {
		return nil, err
	}
	// Charge the entire fetch, including response transit, against freshness.
	s.fetched = start
	return s, nil
}

func single(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func parsePublication(h http.Header, b []byte, issuer string) (*snapshot, error) {
	if len(b) == 0 || len(b) > maxPublicationBytes || b[len(b)-1] != '\n' ||
		single(h, "X-WAVE-JWKS-Version") != "1" ||
		single(h, "X-WAVE-JWKS-Issuer") != issuer ||
		single(h, "X-WAVE-JWKS-Purpose") != "sig" {
		return nil, ErrPublication
	}
	epoch, ok := parseEpoch(single(h, "X-WAVE-JWKS-Epoch"))
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	if !ok || single(h, "X-WAVE-JWKS-SHA256") != digest {
		return nil, ErrPublication
	}
	body, ok := strictObject(b)
	rawKeys, array := body["keys"].([]any)
	if !ok || len(body) != 1 || !array || len(rawKeys) == 0 || len(rawKeys) > 256 {
		return nil, ErrPublication
	}
	keys := make(map[string]*ecdsa.PublicKey, len(rawKeys))
	var previous string
	for _, raw := range rawKeys {
		fields, ok := raw.(map[string]any)
		kid, _ := fields["kid"].(string)
		if !ok || len(fields) != 7 || !label(kid, 256) || kid <= previous ||
			fields["use"] != "sig" || fields["alg"] != "ES256" ||
			fields["kty"] != "EC" || fields["crv"] != "P-256" {
			return nil, ErrPublication
		}
		x, y := coordinate(fields["x"]), coordinate(fields["y"])
		if x == nil || y == nil {
			return nil, ErrPublication
		}
		point := append([]byte{4}, x...)
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(point, y...))
		if err != nil {
			return nil, ErrPublication
		}
		keys[kid] = key
		previous = kid
	}
	return &snapshot{keys: keys, epoch: epoch, digest: digest}, nil
}

func coordinate(value any) []byte {
	s, _ := value.(string)
	data, ok := decodeSegment(s)
	if !ok || len(data) != 32 {
		return nil
	}
	return data
}

func decodeSegment(s string) ([]byte, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return data, err == nil && len(data) > 0 && base64.RawURLEncoding.EncodeToString(data) == s
}
