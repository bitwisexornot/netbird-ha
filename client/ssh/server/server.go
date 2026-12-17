// server.go|client/ssh/server/server.go|rev 4.2.0
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
	cryptossh "golang.org/x/crypto/ssh"
	"golang.org/x/exp/maps"

	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"
	"github.com/bitwisexornot/netbranch/client/iface/wgbackend"
	"github.com/bitwisexornot/netbranch/client/ssh/detection"
	"github.com/bitwisexornot/netbranch/shared/auth/jwt"

	sshauth "github.com/bitwisexornot/netbranch/shared/sessionauth"
	"github.com/bitwisexornot/netbranch/util/netrelay"
	"github.com/bitwisexornot/netbranch/version"
)

// DefaultSSHPort is the default SSH port of the NetBranch's embedded SSH server
const DefaultSSHPort = 22

// InternalSSHPort is the port SSH server listens on and is redirected to
const InternalSSHPort = 22022

const (
	errWriteSession = "write session error: %v"
	errExitSession  = "exit session error: %v"

	msgPrivilegedUserDisabled = "privileged user login is disabled"

	cmdInteractiveShell = "<interactive shell>"
	cmdPortForwarding   = "<port forwarding>"
	cmdSFTP             = "<sftp>"
	cmdNonInteractive   = "<idle>"

	// DefaultJWTMaxTokenAge is the default maximum age for JWT tokens accepted by the SSH server.
	// Set to 10 minutes to accommodate identity providers like Azure Entra ID
	// that backdate the iat claim by up to 5 minutes.
	DefaultJWTMaxTokenAge = 10 * 60
)

// directTCPIPDialTimeout bounds how long relayDirectTCPIP waits on a dial to
// the forwarded destination before rejecting the SSH channel.
const directTCPIPDialTimeout = 30 * time.Second

// defaultHandshakeTimeout bounds how long a connection may take to complete the SSH
// handshake and authentication before it is dropped.
const defaultHandshakeTimeout = 60 * time.Second

var (
	ErrPrivilegedUserDisabled = errors.New(msgPrivilegedUserDisabled)
	ErrUserNotFound           = errors.New("user not found")
)

// PrivilegedUserError represents an error when privileged user login is disabled
type PrivilegedUserError struct {
	Username string
}

func (e *PrivilegedUserError) Error() string {
	return fmt.Sprintf("%s for user: %s", msgPrivilegedUserDisabled, e.Username)
}

func (e *PrivilegedUserError) Is(target error) bool {
	return target == ErrPrivilegedUserDisabled
}

// UserNotFoundError represents an error when a user cannot be found
type UserNotFoundError struct {
	Username string
	Cause    error
}

func (e *UserNotFoundError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("user %s not found: %v", e.Username, e.Cause)
	}
	return fmt.Sprintf("user %s not found", e.Username)
}

func (e *UserNotFoundError) Is(target error) bool {
	return target == ErrUserNotFound
}

func (e *UserNotFoundError) Unwrap() error {
	return e.Cause
}

// logSessionExitError logs session exit errors, ignoring EOF (normal close) errors
func logSessionExitError(logger *log.Entry, err error) {
	if err != nil && !errors.Is(err, io.EOF) {
		logger.Warnf(errExitSession, err)
	}
}

// safeLogCommand returns a safe representation of the command for logging.
func safeLogCommand(cmd []string) string {
	if len(cmd) == 0 {
		return cmdInteractiveShell
	}
	if len(cmd) == 1 {
		return cmd[0]
	}
	return fmt.Sprintf("%s [%d args]", cmd[0], len(cmd)-1)
}

// connState tracks the state of an SSH connection for port forwarding and status display.
type connState struct {
	generation   [32]byte
	expiry       *time.Timer
	username     string
	remoteAddr   net.Addr
	portForwards map[string]int
	jwtUsername  string
	// conn is the network connection, closed when jwtUsername loses authorization.
	conn net.Conn
}

// authKey uniquely identifies an authentication attempt by username and remote address.
// Used to temporarily store JWT username between passwordHandler and sessionHandler.
type authKey string

// connKey uniquely identifies an SSH connection by its remote address.
// Used to track authenticated connections for status display and port forwarding.
type connKey string

// preAuthConnKey is the context key under which the connection being authenticated is stored.
type preAuthConnKey struct{}

// netConnContextKey is the ssh.Context key under which connectionValidator leaves
// the network connection for passwordHandler.
type netConnContextKey struct{}

func newAuthKey(username string, remoteAddr net.Addr) authKey {
	return authKey(fmt.Sprintf("%s@%s", username, remoteAddr.String()))
}

// sessionState tracks an active SSH session (shell, command, or subsystem like SFTP).
type sessionState struct {
	session     ssh.Session
	sessionType string
	jwtUsername string
}

type Server struct {
	sshServer      *ssh.Server
	listener       net.Listener
	extraListeners []net.Listener
	mu             sync.RWMutex
	hostKeyPEM     []byte

	// sessions tracks active SSH sessions (shell, command, SFTP).
	// These are created when a client opens a session channel and requests shell/exec/subsystem.
	sessions map[sessionKey]*sessionState

	// pendingAuthJWT temporarily stores JWT username during the auth→session handoff.
	// Populated in passwordHandler, consumed in sessionHandler/sftpSubsystemHandler.
	pendingAuthJWT map[authKey]string

	// connections tracks all SSH connections by their remote address.
	// Populated at authentication time, stores JWT username and port forwards for status display.
	connections map[connKey]*connState

	// openConns tracks every accepted connection until it is closed.
	// The SSH library only tracks a connection once it has authenticated, so Stop closes the others from here.
	openConns map[*trackedConn]struct{}

	allowLocalPortForwarding  bool
	allowRemotePortForwarding bool
	allowRootLogin            bool
	allowSFTP                 bool
	handshakeTimeout          time.Duration
	verifier                  *jwt.Verifier
	cancelRefresh             context.CancelFunc
	authChanged               chan struct{}

	netstackNet *wgbackend.NetstackNet

	wgAddress wgaddr.Address

	remoteForwardListeners map[forwardKey]net.Listener

	jwtConfig *JWTConfig

	authorizer *sshauth.Authorizer

	suSupportsPty    bool
	loginIsUtilLinux bool
}

type JWTConfig struct {
	ManagementOrigin string
	Issuer           string
	KeysLocation     string
	MaxTokenAge      int64
	Audiences        []string
}

// Config contains all SSH server configuration options
type Config struct {
	// Mandatory, locally enrolled Dashboard JWT configuration.
	JWT *JWTConfig

	// HostKey is the SSH server host key in PEM format
	HostKeyPEM []byte

	// Auth is the fine-grained authorization to open with. Nil starts with an
	// empty authorizer, which authorizes nobody until UpdateSSHAuth is called.
	// Setting it here rather than afterwards means the server never accepts a
	// login before it knows who is allowed.
	Auth *sshauth.Config

	// NetstackNet, when non-nil, makes the SSH server listen via the
	// supplied userspace network stack instead of an OS socket.
	NetstackNet *wgbackend.NetstackNet

	// NetworkValidation, when non-zero, restricts inbound connections to
	// peers inside the NetBranch overlay defined by this WireGuard address.
	NetworkValidation wgaddr.Address
}

// SessionInfo contains information about an active SSH session
type SessionInfo struct {
	Username      string
	RemoteAddress string
	Command       string
	JWTUsername   string
	PortForwards  []string
}

// New creates an SSH server instance from the supplied Config. Fields are
// read once at construction; mutating Config afterwards has no effect.
// A missing JWT configuration prevents Start.
func New(config *Config) *Server {
	s := &Server{
		mu:                     sync.RWMutex{},
		hostKeyPEM:             config.HostKeyPEM,
		netstackNet:            config.NetstackNet,
		wgAddress:              config.NetworkValidation,
		sessions:               make(map[sessionKey]*sessionState),
		pendingAuthJWT:         make(map[authKey]string),
		remoteForwardListeners: make(map[forwardKey]net.Listener),
		connections:            make(map[connKey]*connState),
		openConns:              make(map[*trackedConn]struct{}),
		authChanged:            make(chan struct{}),
		jwtConfig:              config.JWT.clone(),
		authorizer:             sshauth.NewAuthorizer(),
		handshakeTimeout:       defaultHandshakeTimeout,
	}

	if config.Auth != nil {
		s.authorizer.Update(config.Auth)
	}

	return s
}

// Start runs the SSH server
func (s *Server) Start(ctx context.Context, addr netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.validListener(addr) {
		return errSSHEligibility
	}
	if s.sshServer != nil {
		return errors.New("SSH server is already running")
	}

	site, verifier, refresh, err := s.loadSSH(ctx)
	if err != nil {
		return err
	}
	s.suSupportsPty = s.detectSuPtySupport(ctx)
	s.loginIsUtilLinux = s.detectUtilLinuxLogin(ctx)

	ln, addrDesc, err := s.createListener(ctx, addr)
	if err != nil {
		return fmt.Errorf("create listener: %w", err)
	}

	sshServer, err := s.createSSHServer(ln.Addr())
	if err != nil {
		s.closeListener(ln)
		return fmt.Errorf("create SSH server: %w", err)
	}

	s.listener = ln
	s.sshServer = sshServer
	s.verifier = verifier
	monitor, cancel := context.WithCancel(ctx)
	s.cancelRefresh = cancel
	go s.refreshSSH(monitor, site, refresh)
	log.Infof("SSH server started on %s", addrDesc)

	go func() {
		if err := sshServer.Serve(ln); err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			s.logServeError("SSH server error", sshServer, err)
		}
	}()
	return nil
}

// logServeError logs an error returned by a gliderlabs/ssh Server's Serve call. Closing our
// own listener explicitly as a Stop safeguard can race gliderlabs/ssh's own bookkeeping (it
// resets its shutdown signal when a listener registers as the first one), so Serve can return
// a raw "closed network connection" error instead of ssh.ErrServerClosed even on an intentional
// stop. Log at Debug when srv is no longer the server's current one (Stop or a new Start already
// ran), and at Error only when Serve failed while still expected to be running.
func (s *Server) logServeError(msg string, srv *ssh.Server, err error) {
	s.mu.RLock()
	stopped := s.sshServer != srv
	s.mu.RUnlock()

	if stopped {
		log.Debugf("%s: %v", msg, err)
		return
	}
	log.Errorf("%s: %v", msg, err)
}

// AddListener starts serving SSH on an additional address (e.g. IPv6).
// Must be called after Start.
func (s *Server) AddListener(ctx context.Context, addr netip.AddrPort) error {
	s.mu.Lock()
	if !s.validListener(addr) {
		s.mu.Unlock()
		return errSSHEligibility
	}
	srv := s.sshServer
	if srv == nil {
		s.mu.Unlock()
		return errors.New("SSH server is not running")
	}

	ln, addrDesc, err := s.createListener(ctx, addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("create listener: %w", err)
	}

	s.extraListeners = append(s.extraListeners, ln)
	s.mu.Unlock()

	log.Infof("SSH server also listening on %s", addrDesc)

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			s.logServeError(fmt.Sprintf("SSH server error on %s", addrDesc), srv, err)
		}
	}()
	return nil
}

func (s *Server) createListener(ctx context.Context, addr netip.AddrPort) (net.Listener, string, error) {
	if s.netstackNet != nil {
		ln, err := s.netstackNet.ListenTCPAddrPort(addr)
		if err != nil {
			return nil, "", fmt.Errorf("listen on netstack: %w", err)
		}
		return ln, fmt.Sprintf("netstack %s", addr), nil
	}

	tcpAddr := net.TCPAddrFromAddrPort(addr)
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", tcpAddr.String())
	if err != nil {
		return nil, "", fmt.Errorf("listen: %w", err)
	}
	return ln, addr.String(), nil
}

func (s *Server) closeListener(ln net.Listener) {
	if ln == nil {
		return
	}
	if err := ln.Close(); err != nil {
		log.Debugf("listener close error: %v", err)
	}
}

// Stop closes the SSH server, including connections still authenticating and
// remote forwarding listeners, and clears session and connection state.
// It does nothing if already stopped and always returns nil, even if closing fails.
func (s *Server) Stop() error {
	s.mu.Lock()
	sshServer := s.sshServer
	if sshServer == nil {
		s.mu.Unlock()
		return nil
	}
	s.sshServer = nil
	if s.cancelRefresh != nil {
		s.cancelRefresh()
		s.cancelRefresh = nil
	}
	s.verifier = nil
	s.signalAuthChange()
	listener := s.listener
	s.listener = nil
	extraListeners := s.extraListeners
	s.extraListeners = nil
	openConns := maps.Keys(s.openConns)
	s.mu.Unlock()

	// Close outside the lock: session handlers need s.mu for unregisterSession.
	if err := sshServer.Close(); err != nil {
		log.Debugf("close SSH server: %v", err)
	}

	// sshServer.Close only closes listeners its Serve goroutine has already registered via
	// trackListener. A fast Start/Stop flap can race that registration, leaving the listener
	// open even though sshServer.Close returned; close it explicitly as a safeguard, the same
	// way extraListeners are.
	s.closeListener(listener)

	// sshServer.Close only closes authenticated connections. One still in the handshake
	// would otherwise stay open and be able to log in to the stopped server.
	for _, conn := range openConns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("close SSH connection from %s: %v", conn.remoteAddr, err)
		}
	}

	for _, ln := range extraListeners {
		if err := ln.Close(); err != nil {
			log.Debugf("close extra SSH listener: %v", err)
		}
	}

	s.mu.Lock()
	maps.Clear(s.sessions)
	maps.Clear(s.pendingAuthJWT)
	maps.Clear(s.connections)

	for _, listener := range s.remoteForwardListeners {
		if err := listener.Close(); err != nil {
			log.Debugf("close remote forward listener: %v", err)
		}
	}
	maps.Clear(s.remoteForwardListeners)
	s.mu.Unlock()

	return nil
}

// Addr returns the address the SSH server is listening on, or nil if the server is not running
func (s *Server) Addr() net.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.listener == nil {
		return nil
	}

	return s.listener.Addr()
}

// GetStatus returns the current status of the SSH server and active sessions.
func (s *Server) GetStatus() (enabled bool, sessions []SessionInfo) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	enabled = s.sshServer != nil
	reportedAddrs := make(map[string]bool)

	for _, state := range s.sessions {
		info := s.buildSessionInfo(state)
		reportedAddrs[info.RemoteAddress] = true
		sessions = append(sessions, info)
	}

	// Add authenticated connections without sessions (e.g., -N or port-forwarding only)
	for key, connState := range s.connections {
		remoteAddr := string(key)
		if reportedAddrs[remoteAddr] {
			continue
		}
		cmd := cmdNonInteractive
		if len(connState.portForwards) > 0 {
			cmd = cmdPortForwarding
		}
		sessions = append(sessions, SessionInfo{
			Username:      connState.username,
			RemoteAddress: remoteAddr,
			Command:       cmd,
			JWTUsername:   connState.jwtUsername,
			PortForwards:  connState.forwardSnapshot(),
		})
	}

	return enabled, sessions
}

func (s *Server) buildSessionInfo(state *sessionState) SessionInfo {
	session := state.session
	cmd := state.sessionType
	if cmd == "" {
		cmd = safeLogCommand(session.Command())
	}

	remoteAddr := session.RemoteAddr().String()
	info := SessionInfo{
		Username:      sessionUser(session),
		RemoteAddress: remoteAddr,
		Command:       cmd,
		JWTUsername:   state.jwtUsername,
	}

	connState, exists := s.connections[connKey(remoteAddr)]
	if !exists {
		return info
	}

	info.PortForwards = connState.forwardSnapshot()
	if len(connState.portForwards) > 0 && (cmd == cmdInteractiveShell || cmd == cmdNonInteractive) {
		info.Command = cmdPortForwarding
	}

	return info
}

// UpdateSSHAuth updates the SSH fine-grained access control configuration
// This should be called when network map updates include new SSH auth configuration
// Connections of users the new configuration no longer authorizes are closed.
func (s *Server) UpdateSSHAuth(config *sshauth.Config) {
	s.mu.Lock()

	s.authorizer.Update(config)
	s.signalAuthChange()
	revoked := s.revokedConnections()
	s.mu.Unlock()

	// Close outside the lock: trackedConn.Close needs s.mu for handleConnectionClose.
	for _, conn := range revoked {
		if err := conn.Close(); err != nil {
			log.Debugf("close revoked SSH connection: %v", err)
		}
	}
}

// revokedConnections returns the established connections that would not pass
// passwordHandler's authorization anymore. Authorization is checked once per
// connection, so these have to go along with their sessions and port forwards.
// Must be called with s.mu held.
func (s *Server) revokedConnections() []net.Conn {
	var revoked []net.Conn
	for _, state := range s.connections {
		// Connection not authorized by JWT (non-JWT auth path)
		if state.conn == nil {
			continue
		}
		if !s.authorizer.AuthorizeSSH(state.jwtUsername, state.username, state.generation) {
			log.Info("SSH authorization withdrawn, closing connection")
			revoked = append(revoked, state.conn)
		}
	}
	return revoked
}

// JWTConfig returns the JWT authentication this server was built with, or nil
// when JWT authentication is disabled.
func (s *Server) JWTConfig() *JWTConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwtConfig.clone()
}

// AuthConfig returns the fine-grained authorization currently in force, or nil
// when the server has no authorizer.
func (s *Server) AuthConfig() *sshauth.Config {
	s.mu.RLock()
	authorizer := s.authorizer
	s.mu.RUnlock()

	if authorizer == nil {
		return nil
	}
	return authorizer.Config()
}

// The caller holds the server read lock. No mutable connection state
// escapes to concurrent status consumers.
func (c *connState) forwardSnapshot() []string {
	if len(c.portForwards) == 0 {
		return nil
	}
	addresses := maps.Keys(c.portForwards)
	slices.Sort(addresses)
	return addresses
}

// Count active channels to the same destination independently. Bind each
// release to the authenticated connection, even if its address is reused.
func (s *Server) trackForward(ctx ssh.Context, address string) (func(), bool) {
	conn, ok := ctx.Value(netConnContextKey{}).(*trackedConn)
	if !ok || conn == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.connections[connKey(conn.remoteAddr)]
	if state == nil || state.conn != conn || s.sshServer == nil || ctx.Err() != nil {
		return nil, false
	}
	if state.portForwards == nil {
		state.portForwards = make(map[string]int)
	}
	state.portForwards[address]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		state.portForwards[address]--
		if state.portForwards[address] == 0 {
			delete(state.portForwards, address)
		}
	}, true
}

// trackedConn wraps a net.Conn to detect when it closes
type trackedConn struct {
	net.Conn
	server     *Server
	remoteAddr string
	onceClose  sync.Once
}

// Close closes the underlying connection and removes its server tracking once,
// even if closing fails. It returns the underlying connection's close error.
func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.onceClose.Do(func() {
		c.server.handleConnectionClose(c)
	})
	return err
}

// trackConn wraps an accepted connection, registers it so Stop can close it, and leaves it
// in ctx so passwordHandler can record it on the connection state. It returns nil if ctx
// identifies a stopped or replaced SSH server. The SSH server closes the original
// connection when this callback returns nil.
func (s *Server) trackConn(ctx ssh.Context, conn net.Conn) net.Conn {
	tracked := &trackedConn{
		Conn:       conn,
		server:     s,
		remoteAddr: conn.RemoteAddr().String(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sshServer == nil || ctx.Value(ssh.ContextKeyServer) != s.sshServer {
		log.Debugf("SSH connection from %s rejected: server stopped", tracked.remoteAddr)
		return nil
	}

	s.openConns[tracked] = struct{}{}
	ctx.SetValue(netConnContextKey{}, tracked)
	return tracked
}

// handleConnectionClose removes conn from shutdown tracking and removes the
// connection status associated with its remote address.
func (s *Server) handleConnectionClose(conn *trackedConn) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.openConns, conn)

	key := connKey(conn.remoteAddr)
	state, exists := s.connections[key]
	if exists && state.conn != nil && state.conn != conn {
		return
	}
	if exists && state.expiry != nil {
		state.expiry.Stop()
	}
	if exists {
		delete(s.pendingAuthJWT, newAuthKey(state.username, state.remoteAddr))
	}
	if exists && len(state.portForwards) > 0 {
		s.connLogger(state).Info("port forwarding connection closed")
	}
	delete(s.connections, key)
}

func (s *Server) connLogger(state *connState) *log.Entry {
	logger := log.WithField("session", fmt.Sprintf("%s@%s", state.username, state.remoteAddr))
	if state.jwtUsername != "" {
		logger = logger.WithField("jwt_user", state.jwtUsername)
	}
	return logger
}

func (s *Server) findSessionKeyByContext(ctx ssh.Context) sessionKey {
	if ctx == nil {
		return "unknown"
	}

	sshConn := ctx.Value(ssh.ContextKeyConn)
	if sshConn == nil {
		return "unknown"
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for sessionKey, state := range s.sessions {
		if state.session.Context().Value(ssh.ContextKeyConn) == sshConn {
			return sessionKey
		}
	}

	if ctx.User() != "" && ctx.RemoteAddr() != nil {
		return sessionKey(fmt.Sprintf("%s@%s", ctx.User(), ctx.RemoteAddr().String()))
	}

	return "unknown"
}

// connectionValidator returns a tracked connection, or nil to reject it.
// With a valid configured IPv4 address and network, only TCP peers in the NetBranch
// IPv4 or IPv6 subnet are allowed, excluding the server's own IPs. Otherwise,
// network filtering is skipped. Stopped or replaced SSH servers are always rejected.
func (s *Server) connectionValidator(ctx ssh.Context, conn net.Conn) net.Conn {
	s.mu.RLock()
	wgAddr := s.wgAddress
	s.mu.RUnlock()

	if !wgAddr.Network.IsValid() || !wgAddr.IP.IsValid() {
		return nil
	}

	remoteAddr := conn.RemoteAddr()
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok {
		log.Warnf("SSH connection rejected: non-TCP address %s", remoteAddr)
		return nil
	}

	remoteIP, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		log.Warnf("SSH connection rejected: invalid remote IP %s", tcpAddr.IP)
		return nil
	}
	remoteIP = remoteIP.Unmap()

	// Block connections from our own IP (prevent local apps from connecting to ourselves)
	if remoteIP == wgAddr.IP || wgAddr.IPv6.IsValid() && remoteIP == wgAddr.IPv6 {
		log.Warnf("SSH connection rejected from own IP %s", remoteIP)
		return nil
	}

	inV4 := wgAddr.Network.Contains(remoteIP)
	inV6 := wgAddr.IPv6Net.IsValid() && wgAddr.IPv6Net.Contains(remoteIP)
	if !inV4 && !inV6 {
		log.Warnf("SSH connection rejected from non-NetBranch IP %s", remoteIP)
		return nil
	}

	log.Infof("SSH connection from NetBranch peer %s allowed", tcpAddr)
	return s.trackConn(ctx, conn)
}

func (s *Server) createSSHServer(addr net.Addr) (*ssh.Server, error) {
	if err := enableUserSwitching(); err != nil {
		log.Warnf("failed to enable user switching: %v", err)
	}

	serverVersion := fmt.Sprintf("%s-%s", detection.ServerIdentifier, version.NetbranchVersion())
	serverVersion += " " + detection.JWTRequiredMarker

	server := &ssh.Server{
		Addr:    addr.String(),
		Handler: s.sessionHandler,
		SubsystemHandlers: map[string]ssh.SubsystemHandler{
			"sftp": s.sftpSubsystemHandler,
		},
		HostSigners: []ssh.Signer{},
		ChannelHandlers: map[string]ssh.ChannelHandler{
			"session":      s.sessionChannelHandler,
			"direct-tcpip": s.directTCPIPHandler,
		},
		RequestHandlers: map[string]ssh.RequestHandler{
			"tcpip-forward":        s.tcpipForwardHandler,
			"cancel-tcpip-forward": s.cancelTcpipForwardHandler,
		},
		ConnCallback:     s.connectionValidator,
		HandshakeTimeout: s.handshakeTimeout,
		Version:          serverVersion,
	}

	server.PasswordHandler = s.passwordHandler
	server.ServerConfigCallback = trackPreAuthConn

	hostKeyPEM := ssh.HostKeyPEM(s.hostKeyPEM)
	if err := server.SetOption(hostKeyPEM); err != nil {
		return nil, fmt.Errorf("set host key: %w", err)
	}

	s.configurePortForwarding(server)
	return server, nil
}

// trackPreAuthConn stores the connection being authenticated in its context, which gives
// passwordHandler the user name of the auth request it is handling.
func trackPreAuthConn(ctx ssh.Context) *cryptossh.ServerConfig {
	return &cryptossh.ServerConfig{
		PreAuthConnCallback: func(conn cryptossh.ServerPreAuthConn) {
			ctx.SetValue(preAuthConnKey{}, conn)
		},
	}
}

func (s *Server) storeRemoteForwardListener(key forwardKey, ln net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remoteForwardListeners[key] = ln
}

func (s *Server) removeRemoteForwardListener(key forwardKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	ln, exists := s.remoteForwardListeners[key]
	if !exists {
		return false
	}

	delete(s.remoteForwardListeners, key)
	if err := ln.Close(); err != nil {
		log.Debugf("remote forward listener close error: %v", err)
	}

	return true
}

// removeRemoteForwardListenerIfCurrent deletes the map entry for key, but only when it still
// holds ln. The forward's accept-loop goroutine calls this on exit (connection closed or
// revoked, with no explicit cancel-tcpip-forward); the guard keeps it from deleting a fresh
// listener that a later tcpip-forward request may already have stored for the same key.
func (s *Server) removeRemoteForwardListenerIfCurrent(key forwardKey, ln net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if current, exists := s.remoteForwardListeners[key]; exists && current == ln {
		delete(s.remoteForwardListeners, key)
	}
}

func (s *Server) directTCPIPHandler(srv *ssh.Server, conn *cryptossh.ServerConn, newChan cryptossh.NewChannel, ctx ssh.Context) {
	logger := s.getRequestLogger(ctx)

	release, ok := acquireConnSlot(ctx, directTCPIPCountKey{}, maxDirectTCPIPPerConn)
	if !ok {
		logger.Warnf("local port forwarding denied: too many forwarded connections")
		_ = newChan.Reject(cryptossh.ResourceShortage, "too many forwarded connections")
		return
	}
	defer release()

	var payload struct {
		Host           string
		Port           uint32
		OriginatorAddr string
		OriginatorPort uint32
	}

	if err := cryptossh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		if err := newChan.Reject(cryptossh.ConnectionFailed, "parse payload"); err != nil {
			logger.Debugf("channel reject error: %v", err)
		}
		return
	}

	s.mu.RLock()
	allowLocal := s.allowLocalPortForwarding
	s.mu.RUnlock()

	if !allowLocal {
		logger.Warnf("local port forwarding denied for %s: disabled", net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port))))
		_ = newChan.Reject(cryptossh.Prohibited, "local port forwarding disabled")
		return
	}

	if err := s.checkPortForwardingPrivileges(ctx, "local", payload.Port); err != nil {
		logger.Warnf("local port forwarding denied for %s: %v", net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port))), err)
		_ = newChan.Reject(cryptossh.Prohibited, "insufficient privileges")
		return
	}

	hostPort := net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port)))
	forwardAddr := "-L " + hostPort
	untrack, ok := s.trackForward(ctx, forwardAddr)
	if !ok {
		_ = newChan.Reject(cryptossh.Prohibited, "connection closed")
		return
	}
	defer untrack()
	logger.Infof("local port forwarding: %s", hostPort)

	s.relayDirectTCPIP(ctx, newChan, payload.Host, int(payload.Port), logger)
}

// relayDirectTCPIP is a netrelay-based replacement for gliderlabs'
// DirectTCPIPHandler. The upstream handler closes both sides on the first
// EOF; netrelay.Relay propagates CloseWrite so each direction drains on its
// own terms.
func (s *Server) relayDirectTCPIP(ctx ssh.Context, newChan cryptossh.NewChannel, host string, port int, logger *log.Entry) {
	dest := net.JoinHostPort(host, strconv.Itoa(port))

	dialer := net.Dialer{Timeout: directTCPIPDialTimeout}
	dconn, err := dialer.DialContext(ctx, "tcp", dest)
	if err != nil {
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}

	ch, reqs, err := newChan.Accept()
	if err != nil {
		_ = dconn.Close()
		return
	}
	go cryptossh.DiscardRequests(reqs)

	netrelay.Relay(ctx, dconn, ch, netrelay.Options{Logger: logger})
}
