// wire_test.go|management/server/issuerstate/transport/wire_test.go|rev 2.1.0

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestExactJSON(t *testing.T) {
	var obj struct {
		Count int64   `json:"count"`
		OK    bool    `json:"ok"`
		Name  *string `json:"name"`
	}
	for _, s := range []string{
		`{"count":1,"name":null}`,
		`{"Count":1,"ok":true,"name":null}`,
		`{"count":1,"\u0063ount":2,"ok":true,"name":null}`,
		`{"count":1.0,"ok":true,"name":null}`,
		`{"count":-0,"ok":true,"name":null}`,
		`{"count":true,"ok":true,"name":null}`,
		`{"count":1,"ok":true,"name":"\udc00"}`,
		`{"count":1,"ok":null,"name":null}`,
		`{"count":1,"ok":true,"name":null}{}`,
	} {
		if Decode([]byte(s), &obj) == nil {
			t.Fatal("accepted", s)
		}
	}
	if Decode([]byte(`{"count":9223372036854775807,"ok":true,"name":null}`), &obj) != nil {
		t.Fatal("valid int64")
	}
}

func TestExactResponse(t *testing.T) {
	key, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := Client{key: key, c: Config{ClientSHA256: SHA256([]byte("client")), SigningSHA256: SHA256(key)}}
	req := []byte("{}\n")
	reply := "{\"ok\":true}\n"
	path := "/private/poll"
	msg := "WAVE-EXCHANGE\n" + path + "\n" + c.c.ClientSHA256 + "\n" + SHA256(req) + "\n" + SHA256([]byte(reply)) + "\n"
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-WAVE-Signing-Key: %s\r\nX-WAVE-Content-SHA256: %s\r\nX-WAVE-Signature: %s\r\n\r\n%s", len(reply), c.c.SigningSHA256, SHA256([]byte(reply)), sig, reply)
	for i, v := range []string{raw, raw + "\n", strings.Replace(raw, "Content-Type:", "Transfer-Encoding: chunked\r\nContent-Type:", 1), strings.Replace(raw, "Content-Length: ", "Content-Length: 0", 1), strings.Replace(raw, "Connection:", "Connection: close\r\nConnection:", 1), strings.Replace(raw, "true", "true ", 1), strings.Replace(raw, sig, strings.Repeat("a", 86), 1)} {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			headers, body, _ := strings.Cut(v, "\r\n\r\n")
			_, _ = io.WriteString(b, headers+"\r\n\r\n")
			_, _ = io.WriteString(b, body)
		}()
		var evidence Evidence
		_, e = c.reply(a, time.Now().Add(time.Second), path, req, &evidence)
		a.Close()
		if i == 0 && evidence.Signature != sig {
			t.Fatal("missing signature")
		}
		if (e == nil) != (i == 0) {
			t.Fatal("case", i, e)
		}
	}
	if Verify(key, path, c.c.ClientSHA256, []byte("{}"), []byte(reply), sig) || Verify(key, "/private/ack", c.c.ClientSHA256, req, []byte(reply), sig) {
		t.Fatal("response reused")
	}
	if _, e = c.Post(context.Background(), "/private/decide?bad", req); e == nil {
		t.Fatal("unapproved path")
	}
}

func TestTranscriptDomains(t *testing.T) {
	key, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, req, res := SHA256([]byte("leaf")), SHA256([]byte("request")), SHA256([]byte("response"))
	for _, path := range []string{"/private/credential-check", "/private/sponsor", "/private/resource-status", "/private/credential-status", "/private/unapproved"} {
		for _, domain := range []string{"WAVE-EXCHANGE", "WAVE-EXCHANGE/1", "WAVE-EXCHANGE/2"} {
			sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(strings.Join([]string{domain, path, leaf, req, res, ""}, "\n"))))
			want := domain == "WAVE-EXCHANGE" && !strings.Contains(path, "unapproved")
			if want != VerifyDigests(key, path, leaf, req, res, sig) || VerifyDigests(key, path, leaf, res, req, sig) || VerifyDigests(key, path, leaf, req, res+"\n", sig) {
				t.Fatal(domain, path)
			}
		}
	}
}

func TestInterruptedHeaders(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() { defer b.Close(); _, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: ") }()
	_, err := (&Client{}).reply(a, time.Now().Add(time.Second), "/private/poll", nil, &Evidence{})
	if err != ErrUnavailable {
		t.Fatal("interruption must not consume or latch", err)
	}
}
