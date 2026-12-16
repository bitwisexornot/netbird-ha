//go:build e2e && linux

package harness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const clientAlias = "client"

// The daemon owns the writable resolver configuration in its private /etc.
// Do not expose the main guest's systemd-resolved socket to a peer namespace.
const clientNamespaceSetup = `
set -eu
work=$1
name=$2
hosts=$3
shift 3
mount --bind "$work/profile" /var/lib/netbranch
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$work/etc-upper,workdir=$work/etc-work" /etc
install -m 0644 "$hosts" /etc/hosts
rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
sed -i 's/^hosts[[:space:]]*:.*/hosts: files dns/' /etc/nsswitch.conf
if [ -d /run/dbus ]; then
    mount --bind "$work/no-dbus" /run/dbus
fi
hostname -- "$name"
exec "$@"
`

type Client struct {
	process       *nativeProcess
	namespace     *namespace
	binary        string
	name          string
	workDir       string
	daemonAddress string
}

// clientOptions is what the ClientOption values assemble.
type clientOptions struct {
	name string
}

// ClientOption adjusts how StartClient runs the client.
type ClientOption func(*clientOptions)

// WithClientName names the client, which sets both its network alias and its
// container hostname. The hostname matters beyond addressing: the client reports
// it to management at registration, so it is the name the peer appears under in
// the API.
//
// Required to run more than one client against the same server — the default name
// is shared, and two containers cannot hold the same alias on one network.
func WithClientName(name string) ClientOption {
	return func(o *clientOptions) { o.name = name }
}

// StartClient starts the staged agent and enrolls it in its own guest namespace.
func StartClient(ctx context.Context, c *Combined, setupKey string, opts ...ClientOption) (*Client, error) {
	o := clientOptions{name: clientAlias}
	for _, opt := range opts {
		opt(&o)
	}
	staged, err := stage(ctx)
	if err != nil {
		return nil, err
	}
	binary, err := executable("client", staged.Client)
	if err != nil {
		return nil, err
	}
	workDir, err := os.MkdirTemp("", "nb-e2e-client-*")
	if err != nil {
		return nil, err
	}
	cl := &Client{binary: binary, name: o.name, workDir: workDir,
		daemonAddress: "unix://" + filepath.Join(workDir, "daemon.sock")}
	ok := false
	defer func() {
		if !ok {
			_ = cl.Terminate(context.Background())
		}
	}()
	cl.namespace, err = c.network.newPeer(ctx)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{
		"/var/lib/netbranch", filepath.Join(workDir, "profile"), filepath.Join(workDir, "etc-upper"),
		filepath.Join(workDir, "etc-work"), filepath.Join(workDir, "no-dbus"),
	} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
	}
	cmd := []string{"unshare", "--mount", "--uts", "--propagation", "private", "--", "/bin/sh", "-c",
		clientNamespaceSetup, "fixture", workDir, cl.name, filepath.Join("/etc/netns", cl.namespace.name, "hosts")}
	cmd = append(cmd, cl.cli("service", "run", "--config", filepath.Join(workDir, "client.json"))...)
	cl.process, err = launch(workDir, cl.namespace.command(cmd...), map[string]string{"NB_RELAY_TRANSPORT": "ws"})
	if err != nil {
		return nil, err
	}
	ready, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = cl.process.ready(ready, "client daemon", func(ctx context.Context) bool {
		s, err := os.Stat(filepath.Join(workDir, "daemon.sock"))
		return err == nil && s.Mode()&os.ModeSocket != 0
	})
	if err != nil {
		// Enrollment has not started, so this log contains only daemon setup.
		diagnostic := strings.TrimSpace(cl.process.logs())
		if len(diagnostic) > 1024 {
			diagnostic = diagnostic[:1024]
		}
		return nil, fmt.Errorf("%w: %s", err, diagnostic)
	}
	keyFile := filepath.Join(workDir, "setup-key")
	if err := os.WriteFile(keyFile, []byte(setupKey+"\n"), 0600); err != nil {
		return nil, err
	}
	defer os.Remove(keyFile)
	code, output, err := cl.Exec(ctx, "netbranch", "up", "--management-url", c.exposedURL, "--setup-key-file", keyFile, "--hostname", o.name)
	if err != nil {
		return nil, fmt.Errorf("enroll client: %w", err)
	}
	if code != 0 {
		diagnostic := strings.TrimSpace(output)
		if setupKey != "" {
			diagnostic = strings.ReplaceAll(diagnostic, setupKey, "[redacted]")
		}
		if len(diagnostic) > 1024 {
			diagnostic = diagnostic[:1024]
		}
		return nil, fmt.Errorf("enroll client exited %d: %s", code, diagnostic)
	}
	ok = true
	return cl, nil
}

func (cl *Client) cli(args ...string) []string {
	return append([]string{cl.binary, "--daemon-addr", cl.daemonAddress, "--log-file", "console"}, args...)
}

func (cl *Client) command(args ...string) []string {
	return append([]string{
		"nsenter", "--target", strconv.Itoa(cl.process.cmd.Process.Pid),
		"--net", "--mount", "--uts", "--",
	}, args...)
}

// Exec runs a guest-native command with the client's network and resolver.
func (cl *Client) Exec(ctx context.Context, args ...string) (int, string, error) {
	if len(args) == 0 {
		return 0, "", fmt.Errorf("missing client command")
	}
	if args[0] == "netbranch" {
		args = cl.cli(args[1:]...)
	}
	return execOutput(ctx, cl.command(args...), nil)
}

// Hostname returns the container hostname the client reports to management —
// the name the registered peer appears under in the peers API.
func (cl *Client) Hostname() string {
	return cl.name
}

// Restart bounces the client connection (netbranch down/up) so it pulls a fresh
// network map — the documented workaround for a freshly-joined client not yet
// seeing a synthesized agent-network service.
func (cl *Client) Restart(ctx context.Context) error {
	return cl.Up(ctx)
}

// Up re-runs `netbranch up` inside the client with the given extra flags (e.g.
// "--allow-remote-jobs"), bouncing the connection first so the new config is
// picked up and re-synced to management. Used to toggle peer options that ride
// on the login/sync request without recreating the container.
func (cl *Client) Up(ctx context.Context, extraArgs ...string) error {
	if code, _, err := cl.Exec(ctx, "netbranch", "down"); err != nil || code != 0 {
		return fmt.Errorf("netbranch down exited %d: %w", code, err)
	}
	code, _, err := cl.Exec(ctx, append([]string{"netbranch", "up"}, extraArgs...)...)
	if err != nil || code != 0 {
		return fmt.Errorf("netbranch up exited %d: %w", code, err)
	}
	return nil
}

func (cl *Client) Status(ctx context.Context) (string, error) {
	code, out, err := cl.Exec(ctx, "netbranch", "status")
	if err != nil || code != 0 {
		return "", fmt.Errorf("netbranch status exited %d: %w", code, err)
	}
	return out, nil
}

// WaitConnected polls until the client reports Management: Connected.
func (cl *Client) WaitConnected(ctx context.Context, timeout time.Duration) error {
	return cl.pollStatus(ctx, timeout, "Management: Connected")
}

// WaitProxyPeer polls until the client sees at least one connected peer — the
// proxy serving the agent-network endpoint. It requires ">=1 connected" rather
// than an exact "1/1" because proxy peers from earlier tests linger in the
// account as disconnected (each proxy container registers a fresh WireGuard key
// and the peer is not removed on teardown), so the count is e.g. "1/2". Only the
// live proxy can be connected, and the caller's subsequent chat is the real
// end-to-end assertion.
func (cl *Client) WaitProxyPeer(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		out, _ := cl.Status(ctx)
		last = out
		if connectedPeers(out) >= 1 {
			return nil
		}
		time.Sleep(3 * time.Second)
	}
	return fmt.Errorf("timed out waiting for a connected proxy peer; last status:\n%s", last)
}

// connectedPeers parses the "Peers count: X/Y Connected" line from `netbranch
// status` and returns X (the connected count), or 0 when absent/unparseable.
func connectedPeers(status string) int {
	for _, line := range strings.Split(status, "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "Peers count:")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			return 0
		}
		n, err := strconv.Atoi(strings.TrimSpace(rest[:slash]))
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

func (cl *Client) pollStatus(ctx context.Context, timeout time.Duration, want string) error {
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		out, _ := cl.Status(ctx)
		last = out
		if strings.Contains(out, want) {
			return nil
		}
		time.Sleep(3 * time.Second)
	}
	return fmt.Errorf("timed out waiting for %q; last status:\n%s", want, last)
}

const (
	// curlExitCouldNotResolve is curl's exit code for a DNS resolution failure, distinct from connection-level failures.
	curlExitCouldNotResolve = 6
	// curlExitCouldNotConnect is curl's exit code for a connection that never
	// established. The probe exists to WAKE the lazy proxy peer, so the first
	// attempt legitimately arrives before WireGuard has brought the tunnel up
	// and fails here — which is propagation, exactly like an early NXDOMAIN,
	// and belongs inside the retry window rather than failing the test outright.
	curlExitCouldNotConnect = 7
	// endpointProbeRetryWindow bounds retries of the transient failures above: the synthesized zone and the tunnel both land a beat after management connects. Still failing after this window is a real failure.
	endpointProbeRetryWindow   = 30 * time.Second
	endpointProbeRetryInterval = 2 * time.Second
)

// ResolveProxyIP GETs https://<endpoint>/ from the client's netns: any HTTP status proves DNS + tunnel and wakes the lazy proxy peer; DNS and connect failures retry, within endpointProbeRetryWindow. Returns the connected IP for --resolve pinning.
func (cl *Client) ResolveProxyIP(ctx context.Context, endpoint string) (string, error) {
	args := []string{
		"curl",
		"-ksS", "-o", "/dev/null",
		"--connect-timeout", "30", "--max-time", "60",
		"-w", "%{remote_ip}",
		"https://" + endpoint + "/",
	}
	deadline := time.Now().Add(endpointProbeRetryWindow)
	for {
		command := cl.command(args...)
		cmd := exec.CommandContext(ctx, command[0], command[1:]...)
		cmd.Env = processEnvironment(nil)
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			ip := strings.TrimSpace(stdout.String())
			if ip == "" {
				return "", fmt.Errorf("got an HTTP response from %s but no remote IP", endpoint)
			}
			return ip, nil
		}

		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || !isTransientProbeExit(exitErr.ExitCode()) {
			return "", fmt.Errorf("no HTTP response from %s: %w (%s)", endpoint, err, strings.TrimSpace(stderr.String()))
		}
		probeErr := fmt.Errorf("endpoint %s not reachable yet: %s", endpoint, strings.TrimSpace(stderr.String()))
		if time.Until(deadline) < endpointProbeRetryInterval {
			return "", probeErr
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w (%w)", probeErr, ctx.Err())
		case <-time.After(endpointProbeRetryInterval):
		}
	}
}

// isTransientProbeExit reports whether a curl exit code describes a state the
// endpoint is expected to pass THROUGH on its way up, rather than a settled
// failure. Anything else — TLS refusal, a protocol error, a bad argument —
// would still be failing after the retry window, so it fails immediately.
func isTransientProbeExit(code int) bool {
	return code == curlExitCouldNotResolve || code == curlExitCouldNotConnect
}

// Wire shapes for Chat.
const (
	// WireChat is the OpenAI-compatible /v1/chat/completions shape.
	WireChat = "chat"
	// WireMessages is the Anthropic /v1/messages shape.
	WireMessages = "messages"
	// WireVertex is the Anthropic-on-Vertex rawPredict shape: the client posts
	// the full Vertex model path and the proxy mints the SA OAuth token.
	WireVertex = "vertex"
	// WireBedrock is the native AWS Bedrock InvokeModel shape: the model id
	// travels in the URL path (/model/{id}/invoke), not the body, so the proxy
	// routes by path. This is what a Bedrock SDK client sends and the shape the
	// model-allowlist guardrail must enforce.
	WireBedrock = "bedrock"
)

// Chat issues a chat-completion POST to the agent-network endpoint over the
// client's tunnel, returning the HTTP status and response body. kind selects
// the wire shape: WireChat (OpenAI) or WireMessages (Anthropic). A non-empty
// sessionID is sent as the universal x-session-id header the proxy records.
func (cl *Client) Chat(ctx context.Context, endpoint, proxyIP, kind, model, prompt, sessionID string) (int, string, error) {
	return cl.ChatPrefixed(ctx, endpoint, proxyIP, "", kind, model, prompt, sessionID)
}

// ChatPrefixed is Chat with a base-URL path prefix prepended to the wire
// path, mirroring agents whose base URL carries a shape-selecting prefix that
// rides through to the upstream — e.g. Claude Code against a Kimi provider
// sets ANTHROPIC_BASE_URL=https://<endpoint>/anthropic so the proxy forwards
// /anthropic/v1/messages to Moonshot's Anthropic surface while the provider's
// upstream URL stays the bare https://api.moonshot.ai. Empty prefix is plain
// Chat.
func (cl *Client) ChatPrefixed(ctx context.Context, endpoint, proxyIP, pathPrefix, kind, model, prompt, sessionID string) (int, string, error) {
	var path, body string
	var headers []string
	switch kind {
	case WireMessages:
		path = "/v1/messages"
		headers = []string{"anthropic-version: 2023-06-01"}
		body = fmt.Sprintf(`{"model":%q,"max_tokens":2048,"messages":[{"role":"user","content":%q}]}`, model, prompt)
	default:
		path = "/v1/chat/completions"
		body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, prompt)
	}
	return cl.post(ctx, endpoint, proxyIP, pathPrefix+path, body, withSessionID(headers, sessionID))
}

// ChatStream is Chat with "stream": true in the request body, so the proxy's
// request parser marks the call as streaming and its response parser takes the
// SSE accumulator rather than the buffered-body path. Pair it with a provider
// pointed at VLLM.StreamURL, which answers every request as an event stream.
func (cl *Client) ChatStream(ctx context.Context, endpoint, proxyIP, kind, model, prompt, sessionID string) (int, string, error) {
	var path, body string
	var headers []string
	switch kind {
	case WireMessages:
		path = "/v1/messages"
		headers = []string{"anthropic-version: 2023-06-01"}
		body = fmt.Sprintf(`{"model":%q,"max_tokens":2048,"stream":true,"messages":[{"role":"user","content":%q}]}`, model, prompt)
	default:
		path = "/v1/chat/completions"
		// include_usage is what makes a real OpenAI stream emit its final usage
		// frame; without it the last chunk carries no tokens at all.
		body = fmt.Sprintf(`{"model":%q,"stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":%q}]}`, model, prompt)
	}
	return cl.post(ctx, endpoint, proxyIP, path, body, withSessionID(headers, sessionID))
}

// Vertex issues an Anthropic-on-Vertex rawPredict POST over the tunnel. Unlike
// Chat, the model is carried in the request path (project/region/model), so the
// proxy routes by path and mints the service-account OAuth token; the body uses
// the Vertex anthropic_version rather than a model field. A non-empty sessionID
// is sent as the universal x-session-id header the proxy records.
func (cl *Client) Vertex(ctx context.Context, endpoint, proxyIP, project, region, model, prompt, sessionID string) (int, string, error) {
	path := fmt.Sprintf("/v1/projects/%s/locations/%s/publishers/anthropic/models/%s:rawPredict", project, region, model)
	body := fmt.Sprintf(`{"anthropic_version":"vertex-2023-10-16","max_tokens":2048,"messages":[{"role":"user","content":%q}]}`, prompt)
	return cl.post(ctx, endpoint, proxyIP, path, body, withSessionID(nil, sessionID))
}

// Bedrock issues a native AWS Bedrock InvokeModel POST over the tunnel. The
// model id is carried in the request path (/model/{id}/invoke), so the proxy
// routes by path; the body uses the bedrock anthropic_version rather than a
// model field. A non-empty sessionID is sent as the universal x-session-id
// header the proxy records.
func (cl *Client) Bedrock(ctx context.Context, endpoint, proxyIP, model, prompt, sessionID string) (int, string, error) {
	path := "/model/" + model + "/invoke"
	body := fmt.Sprintf(`{"anthropic_version":"bedrock-2023-05-31","max_tokens":2048,"messages":[{"role":"user","content":%q}]}`, prompt)
	return cl.post(ctx, endpoint, proxyIP, path, body, withSessionID(nil, sessionID))
}

// withSessionID appends the x-session-id header when sessionID is non-empty.
func withSessionID(headers []string, sessionID string) []string {
	if sessionID == "" {
		return headers
	}
	return append(headers, "x-session-id: "+sessionID)
}

// Get issues a GET to the agent-network endpoint over the client's tunnel.
// Model discovery and the connection-warming probe are read-only endpoints
// that carry no body, so they can't go through the chat helpers.
func (cl *Client) Get(ctx context.Context, endpoint, proxyIP, path string, extraHeaders []string) (int, string, error) {
	return cl.do(ctx, http.MethodGet, endpoint, proxyIP, path, "", extraHeaders)
}

// PostJSON issues an arbitrary JSON POST over the client's tunnel, for wire
// shapes the typed helpers don't cover (token counting, say).
func (cl *Client) PostJSON(ctx context.Context, endpoint, proxyIP, path, body string, extraHeaders []string) (int, string, error) {
	return cl.do(ctx, http.MethodPost, endpoint, proxyIP, path, body, extraHeaders)
}

// post issues a JSON POST. Retained as the shorthand the chat helpers use.
func (cl *Client) post(ctx context.Context, endpoint, proxyIP, path, body string, extraHeaders []string) (int, string, error) {
	return cl.do(ctx, http.MethodPost, endpoint, proxyIP, path, body, extraHeaders)
}

// do runs curl in a throwaway container sharing the client's network
// namespace so the request traverses the WireGuard tunnel, pinning the endpoint
// to the proxy IP. It returns the HTTP status and response body. An empty body
// sends no payload, which is what a GET needs.
func (cl *Client) do(ctx context.Context, method, endpoint, proxyIP, path, body string, extraHeaders []string) (int, string, error) {
	url := "https://" + endpoint + path
	args := []string{
		"curl",
		"-sk", "--connect-timeout", "5", "--max-time", "90",
		"--resolve", endpoint + ":443:" + proxyIP,
		"-o", "/dev/stderr", "-w", "%{http_code}",
		"-X", method, url,
		"-H", "Content-Type: application/json",
	}
	for _, h := range extraHeaders {
		args = append(args, "-H", h)
	}
	if body != "" {
		args = append(args, "--data", body)
	}
	command := cl.command(args...)
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Env = processEnvironment(nil)
	// -w writes the status code to stdout; -o /dev/stderr writes the body to
	// stderr so we can capture both separately.
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return 0, stderr.String(), fmt.Errorf("curl through tunnel: %w", err)
	}

	code := 0
	_, _ = fmt.Sscanf(strings.TrimSpace(stdout.String()), "%d", &code)
	return code, stderr.String(), nil
}

func (cl *Client) Logs(_ context.Context) string { return cl.process.logs() }

func (cl *Client) Terminate(ctx context.Context) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	return errors.Join(cl.process.close(cleanup), cl.namespace.close(cleanup), os.RemoveAll(cl.workDir))
}
