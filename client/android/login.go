// login.go | client/android/login.go | rev 4.0.0
package android

import (
	"context"
	"fmt"
	"path"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/auth"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/mdm"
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
	config  *profilemanager.Config
	cfgPath string
}

// NewAuth instantiate Auth struct and validate the management URL
//
// The configuration at cfgPath is reused when one is already there, and only created when it is
// not. Building a fresh in-memory config unconditionally gives the client a new WireGuard key on
// every call: the peer registers under that key, the key is written out, and any peer registered by
// an earlier call is orphaned on the server. It also breaks a client that enrols and then runs from
// the persisted config, because the identity it registered is not the one it runs with — the
// management stream rejects it with "no peer auth method provided".
//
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

	cfg, err := profilemanager.UpdateOrCreateConfig(inputCfg)
	if err != nil {
		return nil, err
	}
	cfg.ApplyMDMPolicy(policy)

	return &Auth{
		ctx:     context.Background(),
		config:  cfg,
		cfgPath: cfgPath,
	}, nil
}

// NewAuthWithConfig instantiate Auth based on existing config. cfgPath is the
// file the config was loaded from.
func NewAuthWithConfig(ctx context.Context, config *profilemanager.Config, cfgPath string) *Auth {
	return &Auth{
		ctx:     ctx,
		config:  config,
		cfgPath: cfgPath,
	}
}

// The companion passes Context.getCacheDir().getAbsolutePath(). Neither
// the VPN service nor a callback may select a different app or storage root.
func enrollmentRoot(cache string) (string, error) {
	if !path.IsAbs(cache) || path.Clean(cache) != cache || path.Base(cache) != "cache" || path.Dir(cache) == "/" {
		return "", portal.ErrSite
	}
	return path.Join(path.Dir(cache), "no_backup"), nil
}

// PortalInput is implemented by the foreground Activity. The VPN service
// forwards the callback, never a password, factor or remote authorization URL.
type PortalInput interface {
	NoBackupDir() string
	ReadField(origin, subject, field string) ([]byte, error)
	Active() bool
}

func (a *Auth) SaveConfigIfSSOSupported(listener SSOListener) {
	// A previous binding cannot prove that the new portal is provisioned.
	listener.OnError(fmt.Errorf("use native enrollment with the managed portal profile"))
}
func (a *Auth) LoginWithSetupKeyAndSaveConfig(listener ErrListener, setupKey, deviceName string) {
	listener.OnError(fmt.Errorf("machine enrollment unavailable in this build"))
}
func (a *Auth) Login(listener ErrListener, input PortalInput, tv bool) {
	go func() {
		if err := a.login(input, tv); err != nil {
			listener.OnError(err)
			return
		}
		if input == nil || !input.Active() {
			listener.OnError(portal.ErrStale)
			return
		}
		listener.OnSuccess()
	}()
}
func (a *Auth) login(input PortalInput, tv bool) error {
	if tv || input == nil || !input.Active() {
		return portal.ErrStale
	}
	root := input.NoBackupDir()
	ctx := portal.WithMobileRoot(a.ctx, root)
	if a.config == nil || a.config.ManagementURL == nil {
		return portal.ErrSite
	}
	client, err := auth.NewAuth(ctx, a.config.PrivateKey, a.config.ManagementURL, a.config)
	if err != nil {
		return err
	}
	defer client.Close()
	required, err := client.IsLoginRequired(ctx)
	if !input.Active() || root != input.NoBackupDir() {
		return portal.ErrStale
	}
	if err != nil || !required {
		return err
	}
	return foreground(a.ctx, input, tv, a.config.ManagementURL.String(), a.config.PrivateKey, func(ctx context.Context, proof string) error {
		err, _ := client.Login(ctx, "", proof)
		return err
	})
}

func foreground(ctx context.Context, input PortalInput, tv bool, management, private string, submit func(context.Context, string) error) error {
	if tv || input == nil || !input.Active() {
		return fmt.Errorf("foreground enrollment is unavailable on locked, background or TV clients")
	}
	root := input.NoBackupDir()
	active := func() bool { return input.Active() && input.NoBackupDir() == root }
	ctx, cancel := context.WithCancel(portal.WithMobileRoot(ctx, root))
	defer cancel()
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !active() {
					cancel()
					return
				}
			}
		}
	}()
	prompt := func(ctx context.Context, origin, subject string) (portal.Credentials, error) {
		var c portal.Credentials
		for i, v := range []*string{&c.Username, &c.Password, &c.TOTP} {
			if ctx.Err() != nil || !active() {
				return portal.Credentials{}, portal.ErrStale
			}
			b, err := input.ReadField(origin, subject, []string{"username", "password", "totp"}[i])
			if err != nil || ctx.Err() != nil || !active() {
				clear(b)
				return portal.Credentials{}, portal.ErrStale
			}
			*v = string(b)
			clear(b)
		}
		return c, nil
	}
	err := portal.Interactive(ctx, management, private, prompt, func(ctx context.Context, proof string) error {
		if !active() || ctx.Err() != nil {
			return portal.ErrStale
		}
		return submit(ctx, proof)
	})
	if err != nil {
		return err
	}
	if !active() || ctx.Err() != nil {
		return portal.ErrStale
	}
	return nil
}
