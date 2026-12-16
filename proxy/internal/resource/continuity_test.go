// continuity_test.go|proxy/internal/resource/continuity_test.go|rev 4.0.0
package resource

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSameKeyUnderNewLeaf(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(id int64) *gatewayTarget {
		template := &x509.Certificate{SerialNumber: big.NewInt(id), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(nil, template, template, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &gatewayTarget{tls: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Leaf: cert}}}}
	}
	a, b := issue(1), issue(2)
	keys := keyInventory{}
	if !keys.enroll(a) || keys.enroll(b) {
		t.Fatal("duplicate client key across distinct certificates")
	}
	a.policy.ManagementKey = hex.EncodeToString(pub)
	if (keyInventory{}).enroll(a) {
		t.Fatal("client key reused as management signer")
	}
}

func TestBoundedRelease(t *testing.T) {
	for _, fault := range []string{"withdrawn", "cancelled", "healthy"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			content := make([]byte, 128<<10+1)
			w := httptest.NewRecorder()
			observations := 0
			current := func() bool {
				observations++
				if fault == "cancelled" {
					cancel()
				}
				return fault != "withdrawn"
			}
			defer func() {
				r := recover()
				if fault == "healthy" {
					if r != nil || w.Body.Len() != len(content) || observations != 2 {
						t.Fatal("healthy delivery incomplete")
					}
				} else if r != http.ErrAbortHandler || w.Body.Len() != 64<<10 || observations != 1 {
					t.Fatal("released data after cancellation")
				}
			}()
			release(ctx, w, http.NewResponseController(w), content, current, time.Now().Add(2*time.Second))
		})
	}
}
