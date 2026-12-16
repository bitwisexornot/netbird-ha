package server

import (
	"os"
	"os/user"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	"github.com/bitwisexornot/netbranch/client/ssh"
)

func TestSSHServer_SFTPSubsystem(t *testing.T) {
	// Skip SFTP test when running as root due to protocol issues in some environments
	if os.Geteuid() == 0 {
		t.Skip("Skipping SFTP test when running as root - may have protocol compatibility issues")
	}

	// Get current user for SSH connection
	currentUser, err := user.Current()
	require.NoError(t, err, "Should be able to get current user")

	// Generate host key for server
	hostKey, err := ssh.GeneratePrivateKey(ssh.ED25519)
	require.NoError(t, err)

	// Create server with SFTP enabled
	serverConfig := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server := New(serverConfig)
	server.SetAllowSFTP(true)
	server.SetAllowRootLogin(true)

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

	// (currentUser already obtained at function start)

	// Create SSH client connection
	clientConfig := &cryptossh.ClientConfig{
		User: currentUser.Username,
		Auth: []cryptossh.AuthMethod{
			cryptossh.Password(fixtureFor(serverAddr).raw),
		},
		HostKeyCallback: cryptossh.FixedHostKey(hostPubKey),
		Timeout:         5 * time.Second,
	}

	conn, err := cryptossh.Dial("tcp", serverAddr, clientConfig)
	require.NoError(t, err, "SSH connection should succeed")
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("connection close error: %v", err)
		}
	}()

	// Create SFTP client
	sftpClient, err := sftp.NewClient(conn)
	require.NoError(t, err, "SFTP client creation should succeed")
	defer func() {
		if err := sftpClient.Close(); err != nil {
			t.Logf("SFTP client close error: %v", err)
		}
	}()

	// Test basic SFTP operations
	workingDir, err := sftpClient.Getwd()
	assert.NoError(t, err, "Should be able to get working directory")
	assert.NotEmpty(t, workingDir, "Working directory should not be empty")

	// Test directory listing
	files, err := sftpClient.ReadDir(".")
	assert.NoError(t, err, "Should be able to list current directory")
	assert.NotNil(t, files, "File list should not be nil")
}

func TestSSHServer_SFTPDisabled(t *testing.T) {
	// Get current user for SSH connection
	currentUser, err := user.Current()
	require.NoError(t, err, "Should be able to get current user")

	// Generate host key for server
	hostKey, err := ssh.GeneratePrivateKey(ssh.ED25519)
	require.NoError(t, err)

	// Create server with SFTP disabled
	serverConfig := &Config{
		HostKeyPEM: hostKey,
		JWT:        nil,
	}
	server := New(serverConfig)
	server.SetAllowSFTP(false)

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

	// (currentUser already obtained at function start)

	// Create SSH client connection
	clientConfig := &cryptossh.ClientConfig{
		User: currentUser.Username,
		Auth: []cryptossh.AuthMethod{
			cryptossh.Password(fixtureFor(serverAddr).raw),
		},
		HostKeyCallback: cryptossh.FixedHostKey(hostPubKey),
		Timeout:         5 * time.Second,
	}

	conn, err := cryptossh.Dial("tcp", serverAddr, clientConfig)
	require.NoError(t, err, "SSH connection should succeed")
	defer func() {
		if err := conn.Close(); err != nil {
			t.Logf("connection close error: %v", err)
		}
	}()

	// Try to create SFTP client - should fail when SFTP is disabled
	_, err = sftp.NewClient(conn)
	assert.Error(t, err, "SFTP client creation should fail when SFTP is disabled")
}
