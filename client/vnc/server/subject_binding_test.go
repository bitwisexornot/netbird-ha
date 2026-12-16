// subject_binding_test.go|client/vnc/server/subject_binding_test.go|rev 4.1.0
//go:build !js && !ios && !android

package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	sshauth "github.com/bitwisexornot/netbranch/shared/sessionauth"
	sshuserhash "github.com/bitwisexornot/netbranch/shared/sshauth"
)

func TestSessionKeyRemapRevokesOriginalSubject(t *testing.T) {
	_, s, _ := noiseTestServer(t)
	key := registerSessionKey(t, s, "alice")
	head := &connectionHeader{identityVerified: true, clientStatic: key.Public, mode: ModeSession, username: "operator"}
	alice, err := s.authenticateSession(head)
	require.NoError(t, err)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	require.NoError(t, s.registerConnAuth(a, head, alice))
	bob, err := sshuserhash.HashUserID("bob")
	require.NoError(t, err)
	require.NoError(t, b.SetReadDeadline(time.Now().Add(2*time.Second)))
	s.UpdateVNCAuth(&sshauth.Config{
		AuthorizedUsers: []sshuserhash.UserIDHash{bob},
		MachineUsers:    map[string][]uint32{"operator": {0}},
		SessionPubKeys:  []sshauth.SessionPubKey{{PubKey: key.Public, UserIDHash: bob}},
	})
	_, err = b.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	require.Error(t, s.registerConnAuth(c, head, alice))
	require.NoError(t, s.registerConnAuth(c, head, bob.String()))
}

type revokeOnApproval struct{ server *Server }

func (a revokeOnApproval) Request(context.Context, ApprovalInfo) (ApprovalDecision, error) {
	config := a.server.VNCAuth()
	a.server.UpdateVNCAuth(nil)
	a.server.UpdateVNCAuth(config)
	return ApprovalDecision{ViewOnly: true}, nil
}

func TestVNCApprovalAfterRevokeAndRegrant(t *testing.T) {
	_, s, _ := noiseTestServer(t)
	key := registerSessionKey(t, s, "alice")
	head := &connectionHeader{identityVerified: true, clientStatic: key.Public, mode: ModeAttach}
	alice, err := s.authenticateSession(head)
	require.NoError(t, err)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	require.NoError(t, s.registerConnAuth(a, head, alice))
	s.requireApproval = true
	s.approver = revokeOnApproval{s}
	_, err = s.approveRegistered(a, head)
	require.ErrorContains(t, err, "revoked during approval")
	current, err := s.authenticateSession(head)
	require.NoError(t, err)
	require.Equal(t, alice, current)
}
