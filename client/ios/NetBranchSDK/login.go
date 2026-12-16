// login.go | client/ios/NetBranchSDK/login.go | rev 1.0.0
//go:build ios

package NetBranchSDK

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/client/internal/auth"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/mdm"
	"github.com/bitwisexornot/netbranch/client/system"
)

// SSOListener is async listener for mobile framework
type SSOListener interface {
	OnSuccess(bool)
	OnError(error)
}

// ErrListener is async listener for mobile framework
type ErrListener interface {
	OnSuccess()
	OnError(error)
}

// URLOpener it is a callback interface. The Open function will be triggered if
// the backend want to show an url for the user
type URLOpener interface {
	Open(url string, userCode string)
	OnLoginSuccess()
}

// Auth can register or login new client
type Auth struct {
	ctx     context.Context
	cancel  context.CancelFunc
	config  *profilemanager.Config
	base    *profilemanager.Config
	policy  *mdm.Policy
	cfgPath string
}

// NewAuth instantiate Auth struct and validate the management URL.
// Auth is constructed under the active MDM policy: the policy is overlaid on
// the resolved config so the login runs against the enforced values, while
// the persisted config keeps the caller-supplied ones; a caller-supplied
// management URL is ignored while MDM manages that key. A nil fetcher
// disables MDM enforcement.
func NewAuth(cfgPath string, mgmURL string, fetcher PolicyFetcher) (*Auth, error) {
	policy := loaderFor(fetcher).Load()
	inputCfg := profilemanager.ConfigInput{ConfigPath: cfgPath}
	if _, managed := policy.GetString(mdm.KeyManagementURL); !managed {
		inputCfg.ManagementURL = mgmURL
	}

	// Load the existing config when a config file is already present so an
	// interactive re-login reuses the peer's persisted WireGuard private key
	// (and thus its identity) instead of generating a fresh one. Generating a
	// new key registers a brand-new peer on the management server on every
	// re-auth (named after the fallback hostname). Only fall back to a fresh
	// in-memory config for the first-time login when no config file exists yet.
	// DirectUpdateOrCreateConfig uses non-atomic writes so it also works inside
	// the tvOS App Group sandbox where atomic temp-file+rename is blocked.
	var cfg *profilemanager.Config
	var err error
	if cfgPath != "" {
		cfg, err = profilemanager.DirectUpdateOrCreateConfig(inputCfg)
	} else {
		cfg, err = profilemanager.CreateInMemoryConfig(inputCfg)
	}
	if err != nil {
		return nil, err
	}
	a := &Auth{policy: policy, cfgPath: cfgPath}
	if err := a.setBaseConfig(cfg); err != nil {
		return nil, err
	}

	a.ctx, a.cancel = context.WithCancel(context.Background())
	return a, nil
}

// NewAuthWithConfig instantiate Auth based on existing config
func NewAuthWithConfig(ctx context.Context, config *profilemanager.Config) *Auth {
	ctx, cancel := context.WithCancel(ctx)
	return &Auth{
		ctx:    ctx,
		cancel: cancel,
		config: config,
	}
}

// Stop cancels an in-flight operation.
func (a *Auth) Stop() {
	if a.cancel != nil {
		a.cancel()
	}
}

// SaveConfigIfSSOSupported reports whether the management server supports SSO; the config is already persisted by NewAuth.
func (a *Auth) SaveConfigIfSSOSupported(listener SSOListener) {
	if listener == nil {
		log.Errorf("SaveConfigIfSSOSupported: listener is nil")
		return
	}
	go func() {
		sso, err := a.saveConfigIfSSOSupported()
		if err != nil {
			listener.OnError(err)
		} else {
			listener.OnSuccess(sso)
		}
	}()
}

func (a *Auth) saveConfigIfSSOSupported() (bool, error) {
	authClient, err := auth.NewAuth(a.ctx, a.config.PrivateKey, a.config.ManagementURL, a.config)
	if err != nil {
		return false, fmt.Errorf("failed to create auth client: %v", err)
	}
	defer authClient.Close()

	supportsSSO, err := authClient.IsSSOSupported(a.ctx)
	if err != nil {
		return false, fmt.Errorf("failed to check SSO support: %v", err)
	}

	return supportsSSO, nil
}

// LoginWithSetupKeyAndSaveConfig registers the peer with the setup key; the config is already persisted by NewAuth.
func (a *Auth) LoginWithSetupKeyAndSaveConfig(resultListener ErrListener, setupKey string, deviceName string) {
	if resultListener == nil {
		log.Errorf("LoginWithSetupKeyAndSaveConfig: resultListener is nil")
		return
	}
	go func() {
		err := a.loginWithSetupKeyAndSaveConfig(setupKey, deviceName)
		if err != nil {
			resultListener.OnError(err)
		} else {
			resultListener.OnSuccess()
		}
	}()
}

func (a *Auth) loginWithSetupKeyAndSaveConfig(setupKey string, deviceName string) error {
	authClient, err := auth.NewAuth(a.ctx, a.config.PrivateKey, a.config.ManagementURL, a.config)
	if err != nil {
		return fmt.Errorf("failed to create auth client: %v", err)
	}
	defer authClient.Close()

	//nolint
	ctxWithValues := context.WithValue(a.ctx, system.DeviceNameCtxKey, deviceName)
	err, _ = authClient.Login(ctxWithValues, setupKey, "")
	if err != nil {
		return fmt.Errorf("login failed: %v", err)
	}
	return nil
}

// LoginSync performs a synchronous login check without UI interaction
// Used for background VPN connection where user should already be authenticated
func (a *Auth) LoginSync() error {
	authClient, err := auth.NewAuth(a.ctx, a.config.PrivateKey, a.config.ManagementURL, a.config)
	if err != nil {
		return fmt.Errorf("failed to create auth client: %v", err)
	}
	defer authClient.Close()

	// check if we need to generate JWT token
	needsLogin, err := authClient.IsLoginRequired(a.ctx)
	if err != nil {
		return fmt.Errorf("failed to check login requirement: %v", err)
	}

	jwtToken := ""
	if needsLogin {
		return fmt.Errorf("not authenticated")
	}

	err, isAuthError := authClient.Login(a.ctx, "", jwtToken)
	if err != nil {
		if isAuthError {
			// PermissionDenied means registration is required or peer is blocked
			return fmt.Errorf("authentication error: %v", err)
		}
		return fmt.Errorf("login failed: %v", err)
	}

	return nil
}

// Login reports that interactive enrollment is unavailable.
// Deprecated: Use LoginWithDeviceName instead to ensure proper device naming on tvOS
func (a *Auth) Login(resultListener ErrListener, urlOpener URLOpener, forceDeviceAuth bool) {
	// Use empty device name - system will use hostname as fallback
	a.LoginWithDeviceName(resultListener, urlOpener, forceDeviceAuth, "")
}

// LoginWithDeviceName reports that interactive enrollment is unavailable.
// The deviceName parameter allows specifying a custom device name (required for tvOS)
func (a *Auth) LoginWithDeviceName(resultListener ErrListener, urlOpener URLOpener, forceDeviceAuth bool, deviceName string) {
	a.startLogin(resultListener, urlOpener, forceDeviceAuth, deviceName, false)
}

// LoginInteractive is an unsupported compatibility binding.
func (a *Auth) LoginInteractive(resultListener ErrListener, urlOpener URLOpener, forceDeviceAuth bool, deviceName string) {
	a.startLogin(resultListener, urlOpener, forceDeviceAuth, deviceName, true)
}

func (a *Auth) startLogin(resultListener ErrListener, urlOpener URLOpener, forceDeviceAuth bool, deviceName string, skipLoginCheck bool) {
	if resultListener == nil {
		log.Errorf("startLogin: resultListener is nil")
		return
	}
	if urlOpener == nil {
		log.Errorf("startLogin: urlOpener is nil")
		resultListener.OnError(fmt.Errorf("urlOpener is nil"))
		return
	}
	go func() {
		err := a.login(urlOpener, forceDeviceAuth, deviceName, skipLoginCheck)
		if err != nil {
			resultListener.OnError(err)
		} else {
			resultListener.OnSuccess()
		}
	}()
}

func (a *Auth) login(URLOpener, bool, string, bool) error {
	return fmt.Errorf("interactive iOS enrollment is unavailable")
}

// GetConfigJSON returns the config without the MDM overlay as JSON, for persisting it outside the config file (tvOS).
func (a *Auth) GetConfigJSON() (string, error) {
	cfg := a.base
	if cfg == nil {
		cfg = a.config
	}
	if cfg == nil {
		return "", fmt.Errorf("no config available")
	}
	return profilemanager.ConfigToJSON(cfg)
}

// SetConfigFromJSON replaces the config from JSON; the MDM overlay is applied on top for the login.
func (a *Auth) SetConfigFromJSON(jsonStr string) error {
	cfg, err := profilemanager.ConfigFromJSON(jsonStr)
	if err != nil {
		return err
	}
	return a.setBaseConfig(cfg)
}

func (a *Auth) setBaseConfig(base *profilemanager.Config) error {
	// Preserve the original profile keys. Only entirely new profiles may
	// generate an identity. Corrupt key state requires explicit recovery.
	generated, err := base.EnsureIdentity()
	if err != nil {
		return fmt.Errorf("ensure profile identity: %w", err)
	}
	if generated {
		if a.cfgPath != "" {
			// Non-atomic, like NewAuth's own write: the tvOS App Group sandbox
			// blocks the temp-file-and-rename an atomic write needs.
			if err := profilemanager.DirectWriteOutConfig(a.cfgPath, base); err != nil {
				return fmt.Errorf("write out profile config: %w", err)
			}
		} else {
			// No file to write to — this is the tvOS path, where the profile
			// lives in the caller's own store. It persists the new identity by
			// calling GetConfigJSON once the login completes; until then the
			// keys exist only here, and a login that never completes leaves
			// nothing behind.
			log.Infof("provisioned a peer identity for a config with no file on disk")
		}
	}

	overlaid, err := copyConfig(base)
	if err != nil {
		return err
	}
	if a.policy != nil {
		overlaid.ApplyMDMPolicy(a.policy)
	}
	a.base = base
	a.config = overlaid
	return nil
}

func copyConfig(cfg *profilemanager.Config) (*profilemanager.Config, error) {
	raw, err := profilemanager.ConfigToJSON(cfg)
	if err != nil {
		return nil, err
	}
	return profilemanager.ConfigFromJSON(raw)
}
