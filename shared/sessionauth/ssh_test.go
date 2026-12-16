// ssh_test.go|shared/sessionauth/ssh_test.go|rev 4.1.0
package sessionauth

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/shared/sshauth"
)

func TestSSHGenerationIsolation(t *testing.T) {
	const first = "114b42db-45e4-40cf-8179-e0e7ef7120b1"
	const second = "06971b0a-13a2-466b-98bf-e62cb1ebeb20"
	a, err := sshauth.HashUserID(first)
	require.NoError(t, err)
	b, err := sshauth.HashUserID(second)
	require.NoError(t, err)
	x, y, z := [32]byte{1}, [32]byte{2}, [32]byte{3}
	g := NewAuthorizer()
	c := &Config{
		UserIDClaim:     "sub",
		AuthorizedUsers: []sshauth.UserIDHash{a, b},
		MachineUsers:    map[string][]uint32{"operator": {0}, "second": {1}},
		Generations:     map[[32]byte]sshauth.UserIDHash{x: a, y: a, z: b},
	}
	g.Update(c)
	require.True(t, g.AuthorizeSSH(first, "operator", x))
	require.True(t, g.AuthorizeSSH(first, "operator", y))
	require.False(t, g.AuthorizeSSH(first, "operator", z))
	require.False(t, g.AuthorizeSSH(first, "second", x))
	require.False(t, g.AuthorizeSSH(second, "second", x))
	require.True(t, g.AuthorizeSSH(second, "second", z))
	require.False(t, g.AuthorizeSSH(first, "", x))
	require.False(t, g.AuthorizeSSH(first, "operator", [32]byte{}))

	// Mutating the supplied map or a snapshot cannot change current state.
	delete(c.Generations, x)
	next := g.Config()
	delete(next.Generations, x)
	require.True(t, g.AuthorizeSSH(first, "operator", x))
	g.Update(next)
	require.False(t, g.AuthorizeSSH(first, "operator", x))
	require.True(t, g.AuthorizeSSH(first, "operator", y))
	require.True(t, g.AuthorizeSSH(second, "second", z))
	next.UserIDClaim = "preferred_username"
	g.Update(next)
	require.False(t, g.AuthorizeSSH(first, "operator", y))
	g.Update(nil)
	require.False(t, g.AuthorizeSSH(second, "second", z))
}
