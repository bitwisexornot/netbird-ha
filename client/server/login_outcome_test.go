// login_outcome_test.go | client/server/login_outcome_test.go | rev 1.0.0
package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/client/internal"
	"github.com/bitwisexornot/netbranch/client/proto"
)

// Only an explicit authentication denial may trigger an interactive prompt.
func TestLogin_ManagementUnreachableIsReturnedInsteadOfDemandingSSO(t *testing.T) {
	s, _, _, username, _ := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	unreachable := errors.New("create connection: dial context: context deadline exceeded")
	attempts := 0
	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		attempts++
		return false, unreachable
	}

	resp, err := s.Login(userCtx(), &proto.LoginRequest{Username: &username})
	require.Error(t, err)
	require.ErrorIs(t, err, unreachable, "the transport failure was replaced by something else")
	require.Nil(t, resp, "a failed login must not answer with a login response")
	require.Equal(t, 1, attempts)
	require.Nil(t, s.pending, "the daemon started an SSO flow for a peer whose login was never decided")

	status, err := internal.CtxGetState(s.rootCtx).Status()
	require.NoError(t, err)
	require.Equal(t, internal.StatusLoginFailed, status,
		"a peer that could not reach Management is not waiting on a login")
}

func TestLogin_RefusesMissingPortalProfile(t *testing.T) {
	s, _, _, username, _ := setupServerWithProfile(t)
	s.rootCtx = internal.CtxInitState(context.Background())

	s.isLoginRequiredFn = func(context.Context) (bool, error) {
		return true, nil
	}

	_, err := s.Login(userCtx(), &proto.LoginRequest{Username: &username})
	require.Error(t, err)

	status, stateErr := internal.CtxGetState(s.rootCtx).Status()
	require.NoError(t, stateErr)
	require.Equal(t, internal.StatusLoginFailed, status,
		"portal setup must fail without a trust profile")
}

func TestLogin_RefusesSetupKeyBeforeProbe(t *testing.T) {
	s := new(Server)
	resp, err := s.Login(userCtx(), &proto.LoginRequest{SetupKey: "forbidden"})
	require.ErrorContains(t, err, "machine enrollment")
	require.Nil(t, resp)
	require.Nil(t, s.pending)
}
