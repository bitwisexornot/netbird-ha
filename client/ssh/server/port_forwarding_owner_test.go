// port_forwarding_owner_test.go|client/ssh/server/port_forwarding_owner_test.go|rev 4.2.0
package server

import (
	"net"
	"os/user"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	nbssh "github.com/bitwisexornot/netbranch/client/ssh"
)

// Two authenticated transports with the same subject, local username and JWT
// must still own separate forward registrations.
func TestDashboardForwardOwnership(t *testing.T) {
	hostKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	s := New(&Config{HostKeyPEM: hostKey})
	s.SetAllowRootLogin(true)
	s.SetAllowRemotePortForwarding(true)
	addr := StartTestServer(t, s)
	u, err := user.Current()
	require.NoError(t, err)
	f := fixtureFor(addr)
	dial := func() *cryptossh.Client {
		t.Helper()
		c, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{
			User: u.Username, HostKeyCallback: cryptossh.FixedHostKey(f.key),
			Auth: []cryptossh.AuthMethod{cryptossh.Password(f.raw)}, Timeout: 10 * time.Second,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	owner, other := dial(), dial()
	first, err := owner.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	second, err := owner.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NotEqual(t, first.Addr().String(), second.Addr().String())
	firstPort := first.Addr().(*net.TCPAddr).Port
	payload := cryptossh.Marshal(&tcpipForwardMsg{Host: "127.0.0.1", Port: uint32(firstPort)})
	ok, _, err := other.SendRequest("cancel-tcpip-forward", true, payload)
	require.NoError(t, err)
	require.False(t, ok)

	status := func() []string {
		_, sessions := s.GetStatus()
		for _, session := range sessions {
			if session.RemoteAddress == owner.LocalAddr().String() {
				return session.PortForwards
			}
		}
		return nil
	}
	saved := status()
	require.Len(t, saved, 2)
	require.True(t, slices.Contains(saved, "-R "+first.Addr().String()))
	saved[0] = "modified"
	require.NotContains(t, status(), "modified", "status must be a detached snapshot")
	require.NoError(t, first.Close(), "allocated port must be cancellable by its owner")
	require.Eventually(t, func() bool {
		return slices.Equal(status(), []string{"-R " + second.Addr().String()})
	}, 5*time.Second, 20*time.Millisecond)
	// Logout closes the remaining listener even without explicit cancellation.
	s.UpdateSSHAuth(nil)
	require.Eventually(t, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return len(s.remoteForwardListeners) == 0 && len(s.connections) == 0
	}, 5*time.Second, 20*time.Millisecond)
}

func TestForwardSnapshotDetached(t *testing.T) {
	c := &connState{portForwards: map[string]int{"-L two": 2, "-L one": 1}}
	first := c.forwardSnapshot()
	delete(c.portForwards, "-L one")
	require.Equal(t, []string{"-L one", "-L two"}, first)
	require.Equal(t, []string{"-L two"}, c.forwardSnapshot())
}
