// server_test.go|client/ssh/server/server_test.go|rev 4.2.0
package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/user"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	nbssh "github.com/bitwisexornot/netbranch/client/ssh"
)

func TestServer_StartStop(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	serverConfig := &Config{
		HostKeyPEM: key,
		JWT:        nil,
	}
	server := New(serverConfig)

	err = server.Stop()
	assert.NoError(t, err)
}

func TestServer_StopClosesUnauthenticatedConnections(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	server := New(&Config{HostKeyPEM: key})
	serverAddr := StartTestServer(t, server)

	conn, err := net.Dial("tcp", serverAddr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	// The server sends its version first, so reading it means the connection is being served.
	_, err = bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)

	require.NoError(t, server.Stop())

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "connection still in the handshake must be closed by Stop")

	server.mu.RLock()
	defer server.mu.RUnlock()
	assert.Empty(t, server.openConns)
}

// TestServer_RejectsConnectionAfterStop verifies that a connection dialed after Stop has
// returned is never served by the stopped server's stale state. Whether the listener was
// already closed by Stop, or was still briefly open because Serve had not yet registered
// it, is a scheduling detail outside the test's control: either outcome is acceptable, as
// long as the connection is never served.
func TestServer_RejectsConnectionAfterStop(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	server := New(&Config{HostKeyPEM: key})
	serverAddr := StartTestServer(t, server)
	require.NoError(t, server.Stop())

	conn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		// The listener was already closed by Stop; the connection was correctly refused.
		return
	}
	defer func() { _ = conn.Close() }()

	// The listener was still open because Serve had not yet registered it with the
	// embedded SSH server when Stop ran. trackConn must still refuse the connection
	// once Serve's accept loop picks it up, since s.sshServer was already cleared.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "a connection accepted after Stop must be closed, not served")
}

// TestServer_RemoveRemoteForwardListenerIfCurrent verifies that a forward's accept-loop
// goroutine removing its own map entry on exit does not clobber a newer listener that a later
// tcpip-forward request has already stored for the same key (for example after the first
// connection closed or was revoked and a different connection opened the same forward).
func TestServer_RemoveRemoteForwardListenerIfCurrent(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	server := New(&Config{HostKeyPEM: key})

	lnOld, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lnOld.Close() }()

	lnNew, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lnNew.Close() }()

	fk := forwardKey{owner: &cryptossh.ServerConn{}, address: "example.com:2222"}

	t.Run("removes its own entry", func(t *testing.T) {
		server.storeRemoteForwardListener(fk, lnOld)
		server.removeRemoteForwardListenerIfCurrent(fk, lnOld)

		server.mu.RLock()
		_, exists := server.remoteForwardListeners[fk]
		server.mu.RUnlock()
		assert.False(t, exists, "the listener's own entry should be removed")
	})

	t.Run("leaves a newer entry for the same key alone", func(t *testing.T) {
		server.storeRemoteForwardListener(fk, lnOld)
		server.storeRemoteForwardListener(fk, lnNew) // a later forward reused the key

		server.removeRemoteForwardListenerIfCurrent(fk, lnOld) // the old goroutine exits late

		server.mu.RLock()
		current, exists := server.remoteForwardListeners[fk]
		server.mu.RUnlock()
		assert.True(t, exists, "the newer listener must stay registered")
		assert.Same(t, lnNew, current, "the newer listener must not be replaced or removed")
	})
}

func TestSSHServerIntegration(t *testing.T) {
	// Generate host key for server
	hostKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	// Create server with random port
	serverConfig := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server := New(serverConfig)

	server.SetAllowRootLogin(true)
	serverAddr := StartTestServer(t, server)
	defer func() {
		err := server.Stop()
		require.NoError(t, err)
	}()

	// Parse server host key for verification
	hostPrivParsed, err := cryptossh.ParsePrivateKey(hostKey)
	require.NoError(t, err)
	hostPubKey := hostPrivParsed.PublicKey()

	// Get current user for SSH connection
	currentUser, err := user.Current()
	require.NoError(t, err, "Should be able to get current user for test")

	// Create SSH client config
	config := &cryptossh.ClientConfig{
		User: currentUser.Username,
		Auth: []cryptossh.AuthMethod{
			cryptossh.Password(fixtureFor(serverAddr).raw),
		},
		HostKeyCallback: cryptossh.FixedHostKey(hostPubKey),
		Timeout:         3 * time.Second,
	}

	// Connect to SSH server
	client, err := cryptossh.Dial("tcp", serverAddr, config)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("close client: %v", err)
		}
	}()

	// Test creating a session
	session, err := client.NewSession()
	require.NoError(t, err)
	defer func() {
		if err := session.Close(); err != nil {
			t.Logf("close session: %v", err)
		}
	}()

	// Note: Since we don't have a real shell environment in tests,
	// we can't test actual command execution, but we can verify
	// the connection and authentication work
	t.Log("SSH connection and authentication successful")
}

func TestSSHServerMultipleConnections(t *testing.T) {
	// Generate host key for server
	hostKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	// Create server
	serverConfig := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server := New(serverConfig)

	server.SetAllowRootLogin(true)
	serverAddr := StartTestServer(t, server)
	defer func() {
		err := server.Stop()
		require.NoError(t, err)
	}()

	// Parse server host key
	hostPrivParsed, err := cryptossh.ParsePrivateKey(hostKey)
	require.NoError(t, err)
	hostPubKey := hostPrivParsed.PublicKey()

	// Get current user for SSH connection
	currentUser, err := user.Current()
	require.NoError(t, err, "Should be able to get current user for test")

	config := &cryptossh.ClientConfig{
		User: currentUser.Username,
		Auth: []cryptossh.AuthMethod{
			cryptossh.Password(fixtureFor(serverAddr).raw),
		},
		HostKeyCallback: cryptossh.FixedHostKey(hostPubKey),
		Timeout:         3 * time.Second,
	}

	// Test multiple concurrent connections
	const numConnections = 5
	results := make(chan error, numConnections)

	for i := 0; i < numConnections; i++ {
		go func(id int) {
			client, err := cryptossh.Dial("tcp", serverAddr, config)
			if err != nil {
				results <- fmt.Errorf("connection %d failed: %w", id, err)
				return
			}
			defer func() {
				_ = client.Close() // Ignore error in test goroutine
			}()

			session, err := client.NewSession()
			if err != nil {
				results <- fmt.Errorf("session %d failed: %w", id, err)
				return
			}
			defer func() {
				_ = session.Close() // Ignore error in test goroutine
			}()

			results <- nil
		}(i)
	}

	// Wait for all connections to complete
	for i := 0; i < numConnections; i++ {
		select {
		case err := <-results:
			assert.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatalf("Connection %d timed out", i)
		}
	}
}

func TestSSHServerNoAuthModeRejected(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	s := New(&Config{HostKeyPEM: key})
	s.wgAddress.IP = netip.MustParseAddr("127.0.0.1")
	s.wgAddress.Network = netip.MustParsePrefix("127.0.0.0/8")
	require.ErrorIs(t, s.Start(context.Background(), netip.AddrPortFrom(s.wgAddress.IP, InternalSSHPort)), errSSHEligibility)
	require.Nil(t, s.Addr())
}

func TestSSHServerStartStopCycle(t *testing.T) {
	key, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	s := New(&Config{HostKeyPEM: key})
	for i := 0; i < 3; i++ {
		StartTestServer(t, s)
		require.NoError(t, s.Stop())
	}
}

func TestSSHServer_WindowsShellHandling(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping Windows shell test in short mode")
	}

	server := &Server{}

	if runtime.GOOS == "windows" {
		// Test Windows cmd.exe shell behavior
		args := server.getShellCommandArgs("cmd.exe", "echo test")
		assert.Equal(t, "cmd.exe", args[0])
		assert.Equal(t, "-Command", args[1])
		assert.Equal(t, "echo test", args[2])

		// Test PowerShell behavior
		args = server.getShellCommandArgs("powershell.exe", "echo test")
		assert.Equal(t, "powershell.exe", args[0])
		assert.Equal(t, "-Command", args[1])
		assert.Equal(t, "echo test", args[2])
	} else {
		args := server.getShellCommandArgs("/bin/sh", "echo test")
		assert.Equal(t, "/bin/sh", args[0])
		assert.Equal(t, "-c", args[1])
		assert.Equal(t, "echo test", args[2])

		args = server.getShellCommandArgs("/bin/sh", "")
		assert.Equal(t, "/bin/sh", args[0])
		assert.Len(t, args, 1)
	}
}

func TestSSHServer_PortForwardingConfiguration(t *testing.T) {
	hostKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)

	serverConfig1 := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server1 := New(serverConfig1)

	serverConfig2 := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server2 := New(serverConfig2)

	assert.False(t, server1.allowLocalPortForwarding, "Local port forwarding should be disabled by default for security")
	assert.False(t, server1.allowRemotePortForwarding, "Remote port forwarding should be disabled by default for security")

	server2.SetAllowLocalPortForwarding(true)
	server2.SetAllowRemotePortForwarding(true)

	assert.True(t, server2.allowLocalPortForwarding, "Local port forwarding should be enabled when explicitly set")
	assert.True(t, server2.allowRemotePortForwarding, "Remote port forwarding should be enabled when explicitly set")
}
