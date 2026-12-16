// auth.go | client/internal/auth/auth.go | rev 4.0.0
package auth

import (
	"context"
	"net/url"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/internal/pqkem"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/ssh"
	"github.com/bitwisexornot/netbranch/client/system"
	mgm "github.com/bitwisexornot/netbranch/shared/management/client"
)

// Auth manages authentication operations with the management server
// It maintains a long-lived connection and automatically handles reconnection with backoff
type Auth struct {
	mutex         sync.RWMutex
	client        *mgm.GrpcClient
	config        *profilemanager.Config
	privateKey    wgtypes.Key
	mgmURL        *url.URL
	mgmTLSEnabled bool
}

// NewAuth creates a new Auth instance that manages authentication flows
// It establishes a connection to the management server that will be reused for all operations
// The connection is automatically recreated with backoff if it becomes disconnected
func NewAuth(ctx context.Context, privateKey string, mgmURL *url.URL, config *profilemanager.Config) (*Auth, error) {
	if config == nil || mgmURL == nil || mgmURL.User != nil || mgmURL.Scheme != "https" || mgmURL.Hostname() == "" || mgmURL.RawQuery != "" || mgmURL.Fragment != "" {
		return nil, status.Error(codes.InvalidArgument, "invalid local client profile")
	}
	// Validate WireGuard private key
	myPrivateKey, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return nil, err
	}

	// Never probe a default, replacement or uncommissioned Management
	// endpoint before the protected local enrollment has selected it.
	if _, err := portal.Load(ctx, mgmURL.String()); err != nil {
		return nil, status.Error(codes.FailedPrecondition, portal.ErrSite.Error())
	}

	// Determine TLS setting based on URL scheme
	mgmTLSEnabled := mgmURL.Scheme == "https"

	log.Debugf("connecting to Management Service %s", mgmURL.String())
	mgmClient, err := mgm.NewClient(ctx, mgmURL.Host, myPrivateKey, mgmTLSEnabled, config.ManagementAuthKeyOption())
	if err != nil {
		log.Errorf("failed connecting to Management Service %s: %v", mgmURL.String(), err)
		return nil, err
	}

	log.Debugf("connected to the Management service %s", mgmURL.String())

	return &Auth{
		client:        mgmClient,
		config:        config,
		privateKey:    myPrivateKey,
		mgmURL:        mgmURL,
		mgmTLSEnabled: mgmTLSEnabled,
	}, nil
}

// Close closes the management client connection
func (a *Auth) Close() error {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	if a.client == nil {
		return nil
	}
	return a.client.Close()
}

// IsSSOSupported reports locally provisioned interactive enrollment only.
func (a *Auth) IsSSOSupported(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, err := portal.Load(ctx, a.mgmURL.String())
	return err == nil, err
}

// IsLoginRequired checks if login is required by attempting to authenticate with the server
// Automatically retries with backoff and reconnection on connection errors.
func (a *Auth) IsLoginRequired(ctx context.Context) (bool, error) {
	pubSSHKey, err := ssh.GeneratePublicKey([]byte(a.config.SSHKey))
	if err != nil {
		return false, err
	}

	site, err := portal.Load(ctx, a.mgmURL.String())
	if err != nil {
		return false, status.Error(codes.FailedPrecondition, portal.ErrSite.Error())
	}
	a.mutex.RLock()
	transport := a.client
	a.mutex.RUnlock()
	if transport == nil {
		return false, status.Error(codes.Unavailable, "management connection closed")
	}
	if err := transport.ReconcileMutation(site.OperationContext(ctx, time.Time{})); err != nil {
		return false, err
	}
	var needsLogin bool

	err = a.withRetry(ctx, func(client *mgm.GrpcClient) error {
		err := a.doMgmLogin(client, ctx, pubSSHKey)
		if isLoginNeeded(err) {
			needsLogin = true
			return nil
		}
		needsLogin = false
		return err
	})

	return needsLogin, err
}

// Login attempts to log in or register the client with the management server
// Returns error and a boolean indicating if it's an authentication error (permission denied) that should stop retries.
// Automatically retries with backoff and reconnection on connection errors.
func (a *Auth) Login(ctx context.Context, setupKey string, jwtToken string) (error, bool) {
	if setupKey != "" {
		return status.Error(codes.PermissionDenied, "machine enrollment is unavailable in this user-only build"), true
	}
	pubSSHKey, err := ssh.GeneratePublicKey([]byte(a.config.SSHKey))
	if err != nil {
		return err, false
	}

	// Never replay a bearer write after an ambiguous result. A deliberate
	// new sign-in creates a fresh generation and operation ID.
	if jwtToken != "" {
		site, err := portal.Load(ctx, a.mgmURL.String())
		if err != nil {
			return err, true
		}
		claims, err := site.VerifyPeer(ctx, jwtToken, a.config.PrivateKey)
		if err != nil {
			return err, true
		}
		a.mutex.RLock()
		defer a.mutex.RUnlock()
		if a.client == nil {
			return status.Error(codes.Unavailable, "management client closed"), false
		}
		if err := ctx.Err(); err != nil {
			return err, false
		}
		info := system.GetInfo(ctx)
		a.setSystemInfoFlags(info)
		_, err = a.client.RegisterContext(site.OperationContext(ctx, claims.ExpiresAt), "", jwtToken, info, pubSSHKey, a.config.DNSLabels)
		return err, isAuthenticationError(err)
	}
	err = a.withRetry(ctx, func(client *mgm.GrpcClient) error { return a.doMgmLogin(client, ctx, pubSSHKey) })
	return err, isAuthenticationError(err)
}

// doMgmLogin performs the actual login operation with the management service
func (a *Auth) doMgmLogin(client *mgm.GrpcClient, ctx context.Context, pubSSHKey []byte) error {
	sysInfo := system.GetInfo(ctx)
	a.setSystemInfoFlags(sysInfo)
	_, err := client.Login(sysInfo, pubSSHKey, a.config.DNSLabels)
	return err
}

// setSystemInfoFlags sets all configuration flags on the provided system info
func (a *Auth) setSystemInfoFlags(info *system.Info) {
	info.SetFlags(
		a.config.RosenpassEnabled,
		a.config.RosenpassPermissive,
		a.config.ServerSSHAllowed,
		a.config.ServerVNCAllowed,
		a.config.DisableClientRoutes,
		a.config.DisableServerRoutes,
		a.config.DisableDNS,
		a.config.DisableFirewall,
		a.config.BlockLANAccess,
		a.config.BlockInbound,
		a.config.DisableIPv6,
		a.config.SyncMessageVersion,
		a.config.EnableSSHRoot,
		a.config.EnableSSHSFTP,
		a.config.EnableSSHLocalPortForwarding,
		a.config.EnableSSHRemotePortForwarding,
		a.config.DisableSSHAuth,
		a.config.RemoteJobsAllowed,
	)
	local := pqkem.ModeOf(a.config.MLKEMInEffect())
	info.SetPQMLKEM(local.Enabled(), local.Strict())
}

// reconnect closes the current connection and creates a new one
// It checks if the brokenClient is still the current client before reconnecting
// to avoid multiple threads reconnecting unnecessarily
func (a *Auth) reconnect(ctx context.Context, brokenClient *mgm.GrpcClient) error {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	// Double-check: if client has already been replaced by another thread, skip reconnection
	if a.client != brokenClient {
		log.Debugf("client already reconnected by another thread, skipping")
		return nil
	}

	// Create new connection FIRST, before closing the old one
	// This ensures a.client is never nil, preventing panics in other threads
	log.Debugf("reconnecting to Management Service %s", a.mgmURL.String())
	mgmClient, err := mgm.NewClient(ctx, a.mgmURL.Host, a.privateKey, a.mgmTLSEnabled, a.config.ManagementAuthKeyOption())
	if err != nil {
		log.Errorf("failed reconnecting to Management Service %s: %v", a.mgmURL.String(), err)
		// Keep the old client if reconnection fails
		return err
	}

	// Close old connection AFTER new one is successfully created
	oldClient := a.client
	a.client = mgmClient

	if oldClient != nil {
		if err := oldClient.Close(); err != nil {
			log.Debugf("error closing old connection: %v", err)
		}
	}

	log.Debugf("successfully reconnected to Management service %s", a.mgmURL.String())
	return nil
}

// isConnectionError checks if the error is a connection-related error that should trigger reconnection
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	// These error codes indicate connection issues
	return s.Code() == codes.Unavailable ||
		s.Code() == codes.DeadlineExceeded ||
		s.Code() == codes.Canceled ||
		s.Code() == codes.Internal
}

// withRetry wraps an operation with exponential backoff retry logic
// It automatically reconnects on connection errors
func (a *Auth) withRetry(ctx context.Context, operation func(client *mgm.GrpcClient) error) error {
	backoffSettings := &backoff.ExponentialBackOff{
		InitialInterval:     500 * time.Millisecond,
		RandomizationFactor: 0.5,
		Multiplier:          1.5,
		MaxInterval:         10 * time.Second,
		MaxElapsedTime:      2 * time.Minute,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}
	backoffSettings.Reset()

	return backoff.RetryNotify(
		func() error {
			// Capture the client BEFORE the operation to ensure we track the correct client
			a.mutex.RLock()
			currentClient := a.client
			a.mutex.RUnlock()

			if currentClient == nil {
				return status.Errorf(codes.Unavailable, "client is not initialized")
			}

			// Execute operation with the captured client
			err := operation(currentClient)
			if err == nil {
				return nil
			}

			// If it's a connection error, attempt reconnection using the client that was actually used
			if isConnectionError(err) {
				log.Warnf("connection error detected, attempting reconnection: %v", err)

				if reconnectErr := a.reconnect(ctx, currentClient); reconnectErr != nil {
					log.Errorf("reconnection failed: %v", reconnectErr)
					return reconnectErr
				}
				// Return the original error to trigger retry with the new connection
				return err
			}

			// For authentication errors, don't retry
			if isAuthenticationError(err) {
				return backoff.Permanent(err)
			}

			return err
		},
		backoff.WithContext(backoffSettings, ctx),
		func(err error, duration time.Duration) {
			log.Warnf("operation failed, retrying in %v: %v", duration, err)
		},
	)
}

// isAuthenticationError checks if the error is an authentication-related error that should not be retried.
// Returns true if the error is InvalidArgument or PermissionDenied, indicating that retrying won't help.
func isAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	return s.Code() == codes.InvalidArgument || isLoginNeeded(err)
}

// An unsupported protocol, transport failure or invalid request cannot be
// resolved by collecting a password. Only a denied identity can be.
func isLoginNeeded(err error) bool {
	return status.Code(err) == codes.PermissionDenied || status.Code(err) == codes.Unauthenticated
}
