//go:build e2e && linux

package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	nblinkAlias    = "nblink"
	NBLinkPort     = 8080
	nblinkReadyLog = "over the overlay"
)

// ChatPath and ChatBody are the request the forwarder is driven with. They are
// exported so a test can send the very same request with one header changed
// and attribute the difference in the answer to that header alone.
const ChatPath = "/v1/chat/completions"

// NBLink is a running nblink container: a NetBranch peer in userspace mode
// forwarding a local port to an upstream reached inside the tunnel.
type NBLink struct {
	process *nativeProcess
	ns      *namespace
	dir     string
	name    string
	port    int
}

// nblinkOptions is what the NBLinkOption values assemble.
type nblinkOptions struct {
	name        string
	port        int
	extra       []string
	keyAsFile   bool
	stateVolume string
	env         map[string]string
	user        string
}

// NBLinkOption adjusts how StartNBLink runs the forwarder.
type NBLinkOption func(*nblinkOptions)

// NBLinkCheckResult is what a --check run printed and how it exited.
type NBLinkCheckResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// StartNBLink starts an unprivileged forwarder in a guest network namespace.
func StartNBLink(ctx context.Context, c *Combined, setupKey, forward, caCertPath string, opts ...NBLinkOption) (*NBLink, error) {
	o := nblinkOptions{name: nblinkAlias, port: NBLinkPort}
	for _, opt := range opts {
		opt(&o)
	}
	n := &NBLink{name: o.name, port: o.port}
	var err error
	n.dir, err = nblinkWorkDir(ctx)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = n.Terminate(context.Background())
		}
	}()
	n.ns, err = c.network.newPeer(ctx)
	if err != nil {
		return nil, err
	}
	env := map[string]string{
		"NB_MANAGEMENT_URL":  c.exposedURL,
		"NB_SETUP_KEY":       setupKey,
		"NB_FORWARD":         strings.Join(append([]string{forward}, o.extra...), ","),
		"NB_HOSTNAME":        o.name,
		"NB_LOG_LEVEL":       "debug",
		"NB_RELAY_TRANSPORT": "ws",
	}
	if caCertPath != "" {
		ca, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, err
		}
		caPath := filepath.Join(n.dir, "upstream-ca.crt")
		if err := os.WriteFile(caPath, ca, 0444); err != nil {
			return nil, err
		}
		if err := os.Chmod(caPath, 0444); err != nil {
			return nil, err
		}
		env["SSL_CERT_FILE"] = caPath
	}
	if o.keyAsFile {
		keyFile := filepath.Join(n.dir, "key")
		if err := os.WriteFile(keyFile, []byte(setupKey+"\n"), 0440); err != nil {
			return nil, err
		}
		if err := os.Chmod(keyFile, 0440); err != nil {
			return nil, err
		}
		env["NB_SETUP_KEY"] = "file:" + keyFile
	}
	if o.stateVolume != "" {
		state, err := nblinkState(o.stateVolume)
		if err != nil {
			return nil, err
		}
		env["NB_STATE_DIR"] = state
	}
	for key, val := range o.env {
		env[key] = val
	}
	args, err := nblinkCommand(n.dir, o.user)
	if err != nil {
		return nil, err
	}
	n.process, err = launch(n.dir, n.ns.command(args...), env)
	if err != nil {
		return nil, err
	}
	ready, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	if err := n.process.ready(ready, "nblink forwarding", func(context.Context) bool {
		return strings.Contains(n.process.logs(), nblinkReadyLog)
	}); err != nil {
		return nil, err
	}
	ok = true
	return n, nil
}

// Hostname returns the container hostname the embedded client reports to
// management — the name the registered peer appears under in the peers API.
func (n *NBLink) Hostname() string {
	return n.name
}

// Post issues a JSON POST to the forwarder's primary listener and returns the
// HTTP status and response body.
func (n *NBLink) Post(ctx context.Context, path, body string, extraHeaders []string) (int, string, error) {
	return n.do(ctx, n.port, http.MethodPost, path, body, extraHeaders)
}

// PostOn issues a JSON POST to the forwarder's listener on port, for a forward
// added with WithNBLinkForwards.
func (n *NBLink) PostOn(ctx context.Context, port int, path, body string, extraHeaders []string) (int, string, error) {
	return n.do(ctx, port, http.MethodPost, path, body, extraHeaders)
}

// Get issues a GET to the forwarder's primary listener.
func (n *NBLink) Get(ctx context.Context, path string, extraHeaders []string) (int, string, error) {
	return n.do(ctx, n.port, http.MethodGet, path, "", extraHeaders)
}

// Chat issues an OpenAI-shaped chat completion to the forwarder, which proxies
// it to the agent-network endpoint over the tunnel. A non-empty sessionID is
// sent as the x-session-id header the proxy records.
func (n *NBLink) Chat(ctx context.Context, model, prompt, sessionID string) (int, string, error) {
	return n.Post(ctx, ChatPath, ChatBody(model, prompt), withSessionID(nil, sessionID))
}

// do runs curl in a throwaway container sharing the forwarder's network
// namespace, so the request arrives on its loopback listener exactly as a
// process running beside it would send one.
//
// Nothing here pins or rewrites Host: the loopback listener refuses a Host
// that is not its own, and a test that papered over that would stop covering
// it. Callers that want a foreign Host pass it in extraHeaders on purpose.
func (n *NBLink) do(ctx context.Context, port int, method, path, body string, extraHeaders []string) (int, string, error) {
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	return curlStatus(ctx, n.ns, "", url, method, body, extraHeaders)
}

// PostFromNetwork issues a JSON POST to the forwarder by its network alias from
// a separate container on the same network, the way another machine would
// reach a publicly bound forward. A connection that is refused comes back as
// an error, not a status.
func (n *NBLink) PostFromNetwork(ctx context.Context, port int, path, body string, extraHeaders []string) (int, string, error) {
	url := fmt.Sprintf("http://%s:%d%s", n.name, port, path)
	return curlStatus(ctx, nil, fmt.Sprintf("%s:%d:%s", n.name, port, n.ns.ip), url, http.MethodPost, body, extraHeaders)
}

// Stop sends SIGTERM and returns the forwarder's exit status and stop time.
func (n *NBLink) Stop(ctx context.Context, grace time.Duration) (int, time.Duration, error) {
	start := time.Now()
	code, err := n.process.stop(ctx, grace)
	return code, time.Since(start), err
}

func (n *NBLink) Logs(_ context.Context) string { return n.process.logs() }

func (n *NBLink) Terminate(ctx context.Context) error {
	return errors.Join(n.process.close(ctx), n.ns.close(ctx), os.RemoveAll(n.dir))
}

// WithNBLinkName names the forwarder, setting both its network alias and its
// container hostname. The hostname is what the peer registers under, so it is
// the name the peer appears beneath in the peers API.
//
// Required to run a second forwarder against the same server: the default name
// is shared and two containers cannot hold one alias on a network.
func WithNBLinkName(name string) NBLinkOption {
	return func(o *nblinkOptions) { o.name = name }
}

// WithNBLinkForwards adds forwards to the one StartNBLink is given. They are
// passed in the same comma-separated NB_FORWARD, so one process serves all of
// them over one session.
func WithNBLinkForwards(specs ...string) NBLinkOption {
	return func(o *nblinkOptions) { o.extra = append(o.extra, specs...) }
}

// WithNBLinkSetupKeyFile delivers the setup key as a file in the container and
// points NB_SETUP_KEY at it with the file: prefix, instead of putting the key
// itself in the environment.
func WithNBLinkSetupKeyFile() NBLinkOption {
	return func(o *nblinkOptions) { o.keyAsFile = true }
}

// WithNBLinkStateVolume mounts a private guest directory as the state directory
// and sets NB_STATE_DIR, so the peer identity outlives the container. The
// volume is created on first use; RemoveNBLinkState deletes it.
func WithNBLinkStateVolume(volume string) NBLinkOption {
	return func(o *nblinkOptions) { o.stateVolume = volume }
}

// WithNBLinkUser runs the forwarder as uid:gid instead of the image's user,
// the way OpenShift assigns an arbitrary UID in group 0.
func WithNBLinkUser(user string) NBLinkOption {
	return func(o *nblinkOptions) { o.user = user }
}

// WithNBLinkEnv sets an extra environment variable on the forwarder, for
// settings such as NB_ALLOW_PUBLIC_BIND that have no option of their own.
func WithNBLinkEnv(key, value string) NBLinkOption {
	return func(o *nblinkOptions) {
		if o.env == nil {
			o.env = map[string]string{}
		}
		o.env[key] = value
	}
}

// ChatBody builds an OpenAI-shaped chat completion request body.
func ChatBody(model, prompt string) string {
	return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, prompt)
}

func RunNBLinkCheck(ctx context.Context, env map[string]string) (NBLinkCheckResult, error) {
	return RunNBLinkIsolated(ctx, env, "--check")
}

func RunNBLinkIsolated(ctx context.Context, env map[string]string, extraArgs ...string) (NBLinkCheckResult, error) {
	dir, err := nblinkWorkDir(ctx)
	if err != nil {
		return NBLinkCheckResult{}, err
	}
	defer os.RemoveAll(dir)
	args, err := nblinkCommand(dir, "")
	if err != nil {
		return NBLinkCheckResult{}, err
	}
	args = append(append([]string{"--net", "--"}, args...), extraArgs...)
	cmd := exec.CommandContext(ctx, "unshare", args...)
	cmd.Env = processEnvironment(env)
	var out, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err = cmd.Run()
	result := NBLinkCheckResult{Stdout: out.String(), Stderr: stderr.String()}
	var exit *exec.ExitError
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if errors.As(err, &exit) {
		result.ExitCode = exit.ExitCode()
		return result, nil
	}
	return result, err
}

func StopNBLinkDuringStartup(ctx context.Context, env map[string]string, wait, grace time.Duration) (int, time.Duration, string, error) {
	dir, err := nblinkWorkDir(ctx)
	if err != nil {
		return 0, 0, "", err
	}
	defer os.RemoveAll(dir)
	args, err := nblinkCommand(dir, "")
	if err != nil {
		return 0, 0, "", err
	}
	p, err := launch(dir, append([]string{"unshare", "--net", "--"}, args...), env)
	if err != nil {
		return 0, 0, "", err
	}
	defer p.close(context.Background())
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0, 0, p.logs(), ctx.Err()
	case <-timer.C:
	}
	start := time.Now()
	code, err := p.stop(ctx, grace)
	return code, time.Since(start), p.logs(), err
}

func nblinkWorkDir(ctx context.Context) (string, error) {
	staged, err := stage(ctx)
	if err != nil {
		return "", err
	}
	binary, err := executable("nblink", staged.NBLink)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "nb-e2e-nblink-*")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Chmod(dir, 0711); err != nil {
		return "", err
	}
	in, err := os.Open(binary)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(dir, "nblink"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(out, in)
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return "", err
	}
	if err := os.Chmod(filepath.Join(dir, "nblink"), 0755); err != nil {
		return "", err
	}
	cleanup = false
	return dir, nil
}

func nblinkCommand(dir, user string) ([]string, error) {
	uid := "65532"
	if user != "" {
		id, group, ok := strings.Cut(user, ":")
		number, err := strconv.ParseUint(id, 10, 32)
		if !ok || group != "0" || err != nil || number == 0 {
			return nil, fmt.Errorf("nblink test user must be nonroot numeric uid with group 0")
		}
		uid = id
	}
	return []string{
		"unshare", "--mount", "--propagation", "private", "--", "/bin/sh", "-c",
		`if [ -e /dev/net/tun ]; then mount --bind /dev/null /dev/net/tun || exit; fi; exec "$@"`, "fixture",
		"setpriv", "--reuid", uid, "--regid", "0", "--clear-groups", "--bounding-set=-all",
		"--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", filepath.Join(dir, "nblink"),
	}, nil
}

var nblinkStateDirs = struct {
	sync.Mutex
	paths map[string]string
}{paths: make(map[string]string)}

func nblinkState(label string) (string, error) {
	nblinkStateDirs.Lock()
	defer nblinkStateDirs.Unlock()
	if current := nblinkStateDirs.paths[label]; current != "" {
		return current, nil
	}
	dir, err := os.MkdirTemp("", "nb-e2e-nblink-state-*")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0770); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	nblinkStateDirs.paths[label] = dir
	return dir, nil
}

func RemoveNBLinkState(_ context.Context, label string) error {
	nblinkStateDirs.Lock()
	defer nblinkStateDirs.Unlock()
	if dir := nblinkStateDirs.paths[label]; dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		delete(nblinkStateDirs.paths, label)
	}
	return nil
}

func curlStatus(ctx context.Context, ns *namespace, resolve, url, method, body string, headers []string) (int, string, error) {
	args := []string{"curl", "-sS", "--connect-timeout", "5", "--max-time", "90",
		"-o", "/dev/stderr", "-w", "%{http_code}", "-X", method, url, "-H", "Content-Type: application/json"}
	if resolve != "" {
		args = append(args, "--resolve", resolve)
	}
	for _, header := range headers {
		args = append(args, "-H", header)
	}
	if body != "" {
		args = append(args, "--data", body)
	}
	if ns != nil {
		args = ns.command(args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = processEnvironment(nil)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return 0, stderr.String(), fmt.Errorf("native curl: %w", err)
	}
	status, err := strconv.Atoi(strings.TrimSpace(stdout.String()))
	return status, stderr.String(), err
}
