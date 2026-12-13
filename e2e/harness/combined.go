//go:build e2e && linux

package harness

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netbirdio/netbird/shared/management/client/rest"
)

const (
	// combinedAlias is the combined server's network alias AND the deployment
	// domain. The working manual setup uses a single NETBIRD_DOMAIN for the
	// management exposed address, the proxy domain, and the agent-network
	// cluster — so we mirror that: peers reach management/signal/relay at this
	// name, the proxy registers this as its cluster, and the agent-network
	// endpoint is <subdomain>.<combinedAlias>.
	combinedAlias      = "netbird.local"
	combinedExposedURL = "http://" + combinedAlias + ":8080"

	// containerIssuer is the embedded IdP issuer, used only for internal JWT
	// validation (peers authenticate with setup keys / proxy tokens, not OIDC),
	// so the in-container localhost address is fine.
	containerIssuer = "http://localhost:8080/oauth2"
)

// Combined is an uncontainerized server in the disposable QEMU guest.
type Combined struct {
	process    *nativeProcess
	network    *fabric
	namespace  *namespace
	command    []string
	env        map[string]string
	BaseURL    string
	PAT        string
	api        *rest.Client
	workDir    string
	exposedURL string
	issuer     string
}

// combinedOptions is what the CombinedOption values assemble.
type combinedOptions struct {
	geolocation bool
	env         map[string]string
}

// CombinedOption adjusts how StartCombined boots the server. The defaults suit a
// suite that only drives the API; the options exist for the ones that need more
// of the product than that.
type CombinedOption func(*combinedOptions)

// WithGeolocation leaves the GeoLite database download enabled. It is off by
// default because the download adds startup latency that most suites get nothing
// for. A suite asserting on location-based posture checks needs it: management
// evaluates those rules against the database, and without it the rule fails
// instead of passing without having been checked.
func WithGeolocation() CombinedOption {
	return func(o *combinedOptions) { o.geolocation = true }
}

// WithServerEnv adds environment variables to the combined container, overriding
// the defaults on a key collision. For settings this harness does not model
// directly, so a suite needing one does not have to fork the harness to get it.
func WithServerEnv(env map[string]string) CombinedOption {
	return func(o *combinedOptions) {
		if o.env == nil {
			o.env = map[string]string{}
		}
		for k, v := range env {
			o.env[k] = v
		}
	}
}

// combinedEnv is the combined container's environment: setup-PAT enabled so the
// caller can mint an admin token through /api/setup, geolocation off unless the
// suite asked for it, and whatever the suite added on top.
func combinedEnv(o combinedOptions) map[string]string {
	env := map[string]string{
		"NB_SETUP_PAT_ENABLED": "true",
	}
	if !o.geolocation {
		// Skip the GeoLite DB download — it blocks startup and agent-network
		// ingest doesn't use geolocation.
		env["NB_DISABLE_GEOLOCATION"] = "true"
	}
	for k, v := range o.env {
		env[k] = v
	}
	return env
}

// StartCombined starts the staged server and waits for its instance API.
func StartCombined(ctx context.Context, opts ...CombinedOption) (*Combined, error) {
	var o combinedOptions
	for _, opt := range opts {
		opt(&o)
	}
	staged, err := stage(ctx)
	if err != nil {
		return nil, err
	}
	binary, err := executable("combined", staged.Combined)
	if err != nil {
		return nil, err
	}
	workDir, err := os.MkdirTemp("", "nb-e2e-combined-*")
	if err != nil {
		return nil, err
	}
	c := &Combined{workDir: workDir, env: combinedEnv(o)}
	ok := false
	defer func() {
		if !ok {
			_ = c.Terminate(context.Background())
		}
	}()
	c.network, err = newFabric(ctx)
	if err != nil {
		return nil, err
	}
	c.namespace, err = c.network.newPeer(ctx)
	if err != nil {
		return nil, err
	}
	c.BaseURL = "http://" + c.namespace.ip + ":8080"
	c.exposedURL = combinedExposedURL
	c.issuer = containerIssuer
	dataDir := filepath.Join(workDir, "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		return nil, err
	}
	configFile := filepath.Join(workDir, "config.yaml")
	config := strings.ReplaceAll(fmt.Sprintf(combinedConfigYAML, c.exposedURL, !o.geolocation, c.issuer),
		"/nb/data", dataDir)
	if err := os.WriteFile(configFile, []byte(config), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dataDir, PricingDefaultsFileName), []byte(pricingDefaultsYAML), 0600); err != nil {
		return nil, err
	}
	c.command = []string{binary, "--config", configFile}
	if err := c.start(ctx); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

func (c *Combined) start(ctx context.Context) error {
	p, err := launch(c.workDir, c.namespace.command(c.command...), c.env)
	if err != nil {
		return fmt.Errorf("start combined server: %w", err)
	}
	c.process = p
	ready, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	return p.ready(ready, "combined instance API", func(ctx context.Context) bool {
		return isOK(ctx, c.BaseURL+"/api/instance")
	})
}

// CreateProxyTokenCLI mints a global token through the staged server CLI.
func (c *Combined) CreateProxyTokenCLI(ctx context.Context, name string) (string, error) {
	code, out, err := execOutput(ctx,
		c.namespace.command(c.command[0], "token", "create", "--name", name, "--config", c.command[2]), c.env)
	if err != nil {
		return "", fmt.Errorf("run token command: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("token command exited %d", code)
	}
	for _, line := range strings.Split(out, "\n") {
		if token, ok := strings.CutPrefix(strings.TrimSpace(line), "Token:"); ok && strings.TrimSpace(token) != "" {
			return strings.TrimSpace(token), nil
		}
	}
	return "", fmt.Errorf("token not found in CLI output")
}

// SnapshotStoreDB copies the management sqlite store (with WAL/SHM sidecars) out of the bind-mounted
// data dir into dstDir and returns the copy's path; reading a copy avoids locking against live writes.
func (c *Combined) SnapshotStoreDB(dstDir string) (string, error) {
	src := filepath.Join(c.workDir, "data", "store.db")
	if _, err := os.Stat(src); err != nil {
		return "", fmt.Errorf("management store not found at %s: %w", src, err)
	}
	dst := filepath.Join(dstDir, "store.db")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(src + suffix)
		if err != nil {
			if os.IsNotExist(err) && suffix != "" {
				continue // sidecar only exists in WAL mode
			}
			return "", fmt.Errorf("read %s: %w", src+suffix, err)
		}
		if err := os.WriteFile(dst+suffix, data, 0o600); err != nil {
			return "", fmt.Errorf("write %s: %w", dst+suffix, err)
		}
	}
	return dst, nil
}

// Restart restarts the same server binary with the existing data directory.
func (c *Combined) Restart(ctx context.Context) error {
	if err := c.process.close(ctx); err != nil {
		return err
	}
	return c.start(ctx)
}

func (c *Combined) Logs(_ context.Context) string { return c.process.logs() }

func (c *Combined) Terminate(ctx context.Context) error {
	return errors.Join(c.process.close(ctx), c.namespace.close(ctx), c.network.close(ctx), os.RemoveAll(c.workDir))
}
