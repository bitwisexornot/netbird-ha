// service.go | client/ui/authsession/service.go | rev 1.0.0
//go:build !android && !ios && !freebsd && !js

package authsession

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/proto"
)

type ExtendStartParams struct {
	// Unused legacy binding.
	Hint string `json:"hint"`
}

type ExtendStartResult struct {
	VerificationURI         string `json:"verificationUri"`
	VerificationURIComplete string `json:"verificationUriComplete"`
	UserCode                string `json:"userCode"`
	DeviceCode              string `json:"deviceCode"`
	ExpiresIn               int64  `json:"expiresIn"`
}

type ExtendWaitParams struct {
	DeviceCode string `json:"deviceCode"`
	UserCode   string `json:"userCode"`
}

// ExtendResult: ExpiresAt is nil when the peer is ineligible for extension.
// Preempted means a newer WaitExtend took over the IdP poll — a no-op, not a failure.
type ExtendResult struct {
	ExpiresAt *time.Time `json:"sessionExpiresAt,omitempty"`
	Preempted bool       `json:"preempted,omitempty"`
}

// DaemonConn duplicates services.DaemonConn to avoid an import cycle.
type DaemonConn interface {
	Client() (proto.DaemonServiceClient, error)
}

// Session bundles the session-auth daemon RPCs the UI drives.
type Session struct {
	conn    DaemonConn
	mu      sync.Mutex
	pending ExtendWaitParams
}

func NewSession(conn DaemonConn) *Session {
	return &Session{conn: conn}
}

// RequestExtend starts the SSO session-extension flow on the daemon.
func (s *Session) RequestExtend(ctx context.Context, p ExtendStartParams) (ExtendStartResult, error) {
	cli, err := s.conn.Client()
	if err != nil {
		return ExtendStartResult{}, err
	}

	resp, err := cli.RequestExtendAuthSession(ctx, &proto.RequestExtendAuthSessionRequest{})
	if err != nil {
		return ExtendStartResult{}, err
	}
	s.mu.Lock()
	s.pending = ExtendWaitParams{DeviceCode: resp.GetOperation(), UserCode: resp.GetManagementOrigin()}
	s.mu.Unlock()
	// Preserve the desktop binding shape. Neither field authorizes a write.
	return ExtendStartResult{DeviceCode: resp.GetOperation(), UserCode: resp.GetManagementOrigin(), ExpiresIn: resp.GetExpiresIn()}, nil
}

// WaitExtend blocks until the user completes the SSO flow started by RequestExtend.
func (s *Session) WaitExtend(ctx context.Context, p ExtendWaitParams) (ExtendResult, error) {
	cli, err := s.conn.Client()
	if err != nil {
		return ExtendResult{}, err
	}

	s.mu.Lock()
	if p.DeviceCode == "" || p != s.pending {
		s.mu.Unlock()
		return ExtendResult{}, errors.New("no matching foreground approval pending")
	}
	s.pending = ExtendWaitParams{}
	s.mu.Unlock()
	var resp *proto.WaitExtendAuthSessionResponse
	err = portal.InteractiveHandoff(ctx, p.UserCode, p.DeviceCode, true, portal.Desktop, func(ctx context.Context, proof string) error {
		var err error
		resp, err = cli.WaitExtendAuthSession(ctx, &proto.WaitExtendAuthSessionRequest{Operation: p.DeviceCode, AccessToken: proof})
		return err
	})
	if err != nil {
		return ExtendResult{}, err
	}
	out := ExtendResult{}
	if ts := resp.GetSessionExpiresAt(); ts.IsValid() && !ts.AsTime().IsZero() {
		t := ts.AsTime().UTC()
		out.ExpiresAt = &t
	}
	return out, nil
}

// DismissWarning suppresses the daemon's T-FinalWarningLead fallback dialog for
// the current deadline. Best-effort: a stale call is silently swallowed daemon-side.
func (s *Session) DismissWarning(ctx context.Context) error {
	cli, err := s.conn.Client()
	if err != nil {
		return err
	}
	_, err = cli.DismissSessionWarning(ctx, &proto.DismissSessionWarningRequest{})
	return err
}
