// witness_test.go|management/internals/modules/mcpapi/witness_test.go|rev 4.2.0
package mcpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIndependentPublisher(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs an isolated guest with root-owned inventory")
	}
	dir, err := os.MkdirTemp("/run", "nb-observe-")
	require.NoError(t, err)
	defer os.RemoveAll(dir)
	_, p := setup()
	for _, op := range catalog {
		if !external(op.Name) {
			continue
		}
		t.Run(op.Name, func(t *testing.T) {
			pub, key, e := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, e)
			w := Witnesses{1, strings.Repeat("1", 64), p.AccountID, p.UserID, map[string]witnessPin{op.Name: {filepath.Join(dir, "socket"), hex.EncodeToString(pub)}}}
			cfg := witnessConfig{Version: 1, Tool: op.Name, Scope: w.scope(op.Name), KeyFile: filepath.Join(dir, "key"), Input: filepath.Join(dir, "input")}
			write := func(name string, v any) {
				b, e := json.Marshal(v)
				require.NoError(t, e)
				require.NoError(t, os.WriteFile(name, b, 0600))
			}
			inv, role := filepath.Join(dir, "inventory"), filepath.Join(dir, "role")
			write(inv, w)
			write(role, cfg)
			require.NoError(t, os.WriteFile(cfg.KeyFile, key.Seed(), 0600))
			approved, e := LoadWitnesses(inv, w.Profile)
			require.NoError(t, e)
			_, e = LoadWitnesses(inv, strings.Repeat("2", 64))
			require.Error(t, e)
			now := time.Now().Unix()
			fields := map[string]json.RawMessage{}
			for _, name := range strings.Split(op.Projection, ",") {
				switch name {
				case "ready", "readyA", "readyB", "eligible", "continuous":
					fields[name] = []byte("true")
				case "arms":
					fields[name] = []byte("2")
				case "draining":
					fields[name] = []byte("false")
				default:
					fields[name] = []byte("1")
				}
			}
			doc := evidence{op.Name, cfg.Scope, sample{now, now + 5, fields}}
			if op.Name == "list_expiring_certificates" {
				tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
				b, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
				require.NoError(t, e)
				cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
				require.NoError(t, os.WriteFile(cfg.Input, cert, 0600))
				require.Empty(t, certificates(bytes.Repeat(cert, 2), now).Values)
			} else {
				write(cfg.Input, doc)
			}
			pin := w.Sources[op.Name]
			listen, e := net.Listen("unix", pin.Socket)
			require.NoError(t, e)
			serve := func(reuse []byte) <-chan []byte {
				result := make(chan []byte, 1)
				go func() {
					defer close(result)
					c, e := listen.Accept()
					if e != nil {
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(time.Second))
					if reuse != nil {
						_, _ = io.Copy(io.Discard, c)
						_, _ = c.Write(reuse)
						return
					}
					var b bytes.Buffer
					if Publish(role, c, &b) != nil {
						return
					}
					_, _ = c.Write(b.Bytes())
					result <- b.Bytes()
				}()
				return result
			}
			r := serve(nil)
			got := approved.query(t.Context(), p, op)
			require.Equal(t, "current", got["status"])
			replay := <-r
			require.NotEmpty(t, replay)
			serve(replay)
			require.Equal(t, "unavailable", approved.query(t.Context(), p, op)["status"])
			doc.Sample.ObservedAt -= 30
			doc.Sample.ExpiresAt -= 30
			write(cfg.Input, doc)
			serve(nil)
			require.Equal(t, "unavailable", approved.query(t.Context(), p, op)["status"])
			require.NoError(t, listen.Close())
			require.Equal(t, "unavailable", approved.query(t.Context(), p, op)["status"])
			require.NoError(t, os.WriteFile(pin.Socket, replay, 0600))
			require.Equal(t, "unavailable", approved.query(t.Context(), p, op)["status"])
			require.NoError(t, os.Remove(pin.Socket))
			w.Sources["list_peers"] = pin
			write(inv, w)
			_, e = LoadWitnesses(inv, w.Profile)
			require.Error(t, e)
		})
	}
}
