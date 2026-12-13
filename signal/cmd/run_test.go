package cmd

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func setLetsencryptListen(t *testing.T, port int, address string) {
	t.Helper()
	oldPort, oldAddress := signalPort, signalLetsencryptListen
	signalPort, signalLetsencryptListen = port, address
	t.Cleanup(func() {
		signalPort, signalLetsencryptListen = oldPort, oldAddress
	})
}

func TestBindLetsEncryptChallenge_CustomAddress(t *testing.T) {
	setLetsencryptListen(t, 10000, "127.0.0.1:0")

	listener, err := bindLetsEncryptChallenge(&autocert.Manager{})
	require.NoError(t, err)
	require.NotNil(t, listener, "challenge listener should be created on the configured address")
	t.Cleanup(func() { _ = listener.Close() })

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestBindLetsEncryptChallenge_BindFailure(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = occupied.Close() })
	setLetsencryptListen(t, 10000, occupied.Addr().String())

	listener, err := bindLetsEncryptChallenge(&autocert.Manager{})
	require.Error(t, err)
	require.Nil(t, listener, "no listener should be returned when the bind fails")
}

func TestCertManagerTLSConfigAnswersTLSALPN01(t *testing.T) {
	// Disabling the separate listener relies on the main listener answering
	// TLS-ALPN-01 challenges through the cert manager's TLS config.
	cfg := (&autocert.Manager{}).TLSConfig()
	require.Contains(t, cfg.NextProtos, acme.ALPNProto, "cert manager TLS config should offer the ACME TLS-ALPN protocol")
}

func TestServeHTTP_ClosedListenerIsNotAFailure(t *testing.T) {
	listener, err := tls.Listen("tcp", "127.0.0.1:0", (&autocert.Manager{}).TLSConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	server := newSignalHTTPServer(t.Context(), http.NotFoundHandler())
	t.Cleanup(func() { _ = server.Close() })
	done := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		defer close(done)
		reportServeError(errCh, "Signal HTTP", server.Serve(listener))
	}()
	require.NoError(t, listener.Close())

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Signal HTTP server did not exit after closing its listener")
	}
	select {
	case err := <-errCh:
		t.Fatalf("closing the listener reported a failure: %v", err)
	default:
	}
}

func TestReportServeError_KeepsEarlyFailure(t *testing.T) {
	errCh := make(chan error, 1)
	want := errors.New("failed before the run loop waits")
	reportServeError(errCh, "Signal HTTP", want)
	reportServeError(errCh, "other listener", errors.New("secondary failure"))

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, want)
	default:
		t.Fatal("a failure reported before the run loop waits was dropped")
	}
}
