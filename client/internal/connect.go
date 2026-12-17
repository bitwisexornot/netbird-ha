// connect.go | client/internal/connect.go | rev 4.2.0
package internal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/bitwisexornot/netbranch/client/iface/wgaddr"

	"github.com/bitwisexornot/netbranch/client/iface"
	"github.com/bitwisexornot/netbranch/client/iface/device"
	"github.com/bitwisexornot/netbranch/client/iface/netstack"
	"github.com/bitwisexornot/netbranch/client/internal/certproof"
	"github.com/bitwisexornot/netbranch/client/internal/dns"
	"github.com/bitwisexornot/netbranch/client/internal/lazyconn"
	"github.com/bitwisexornot/netbranch/client/internal/listener"
	"github.com/bitwisexornot/netbranch/client/internal/metrics"
	"github.com/bitwisexornot/netbranch/client/internal/peer"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/internal/pqkem"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/internal/statemanager"
	"github.com/bitwisexornot/netbranch/client/internal/stdnet"
	"github.com/bitwisexornot/netbranch/client/internal/tunnelnotifier"
	"github.com/bitwisexornot/netbranch/client/internal/updater"
	"github.com/bitwisexornot/netbranch/client/internal/updater/installer"
	nbnet "github.com/bitwisexornot/netbranch/client/net"
	"github.com/bitwisexornot/netbranch/client/netevents"
	cProto "github.com/bitwisexornot/netbranch/client/proto"
	"github.com/bitwisexornot/netbranch/client/ssh"
	sshconfig "github.com/bitwisexornot/netbranch/client/ssh/config"
	"github.com/bitwisexornot/netbranch/client/system"
	mgm "github.com/bitwisexornot/netbranch/shared/management/client"
	mgmProto "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/relay/auth/hmac"
	relayClient "github.com/bitwisexornot/netbranch/shared/relay/client"
	signal "github.com/bitwisexornot/netbranch/shared/signal/client"
	"github.com/bitwisexornot/netbranch/util"
	"github.com/bitwisexornot/netbranch/version"
)

// androidRunOverride is set on Android to inject mobile dependencies
// when using embed.Client (which calls Run() with empty MobileDependency).
var androidRunOverride func(c *ConnectClient, runningChan chan struct{}, logPath string) error

type ConnectClient struct {
	ctx            context.Context
	runCancel      context.CancelFunc
	runExited      chan struct{}
	runOnce        sync.Once
	runStarted     atomic.Bool
	config         *profilemanager.Config
	statusRecorder *peer.Status

	engine        *Engine
	engineMutex   sync.Mutex
	clientMetrics *metrics.ClientMetrics
	updateManager *updater.Manager

	persistSyncResponse bool
	browserGeneration   string
	// inMemoryState keeps the state manager off disk, for clients that change
	// nothing on the host that a later run would have to restore.
	inMemoryState bool

	// netMgr gates every reconnection loop on OS-reported network
	// availability and sweeps connections on network change.
	netMgr *netevents.Manager
	// netMgrWhenUsed defers the decision to hand netMgr over until Run, once
	// the routing mode is known; see NetEventsFor.
	netMgrWhenUsed bool

	profileOwner        string
	profileOwnerUnknown bool
}

// ConnectClientOption configures optional ConnectClient behavior.
type ConnectClientOption func(*ConnectClient)

// WithBrowserGeneration attaches a generation to one in-memory WASM client.
// The token never enters the profile, persistent journal or network map.
func WithBrowserGeneration(token string) ConnectClientOption {
	return func(c *ConnectClient) {
		if runtime.GOOS == "js" && runtime.GOARCH == "wasm" {
			c.browserGeneration = token
		}
	}
}

// WithInMemoryState keeps client state in memory instead of the default state
// file, so the client neither reads nor writes another installation's state.
func WithInMemoryState() ConnectClientOption {
	return func(c *ConnectClient) { c.inMemoryState = true }
}

// WithNetEvents injects the OS network event handling.
func WithNetEvents(events *netevents.Manager) ConnectClientOption {
	return func(c *ConnectClient) { c.netMgr = events }
}

// WithNetEventsWhenUsed injects events only if the desktop network change
// handling will use them, decided when the client runs; see NetEventsFor.
func WithNetEventsWhenUsed(events *netevents.Manager) ConnectClientOption {
	return func(c *ConnectClient) {
		c.netMgr = events
		c.netMgrWhenUsed = true
	}
}

// WithProfileOwner names the account the active profile belongs to, by uid or SID, whose
// own certificate store answers user certificate posture checks.
func WithProfileOwner(owner string) ConnectClientOption {
	return func(c *ConnectClient) { c.profileOwner = owner }
}

// WithUnknownProfileOwner records that the active profile's owner could not be
// determined, so no user's certificate store answers certificate posture checks.
func WithUnknownProfileOwner() ConnectClientOption {
	return func(c *ConnectClient) { c.profileOwnerUnknown = true }
}

func NewConnectClient(
	ctx context.Context,
	config *profilemanager.Config,
	statusRecorder *peer.Status,
	opts ...ConnectClientOption,
) *ConnectClient {
	// Derive the run context here so Stop owns the cancel that unblocks the run
	// loop. runCancel is set once at construction, so Stop can call it without
	// racing the run loop's startup. Callers therefore need not cancel before Stop.
	runCtx, runCancel := context.WithCancel(ctx)
	c := &ConnectClient{
		ctx:            runCtx,
		runCancel:      runCancel,
		runExited:      make(chan struct{}),
		config:         config,
		statusRecorder: statusRecorder,
		engineMutex:    sync.Mutex{},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *ConnectClient) SetUpdateManager(um *updater.Manager) {
	c.updateManager = um
}

// Run with main logic.
func (c *ConnectClient) Run(runningChan chan struct{}, logPath string) error {
	if androidRunOverride != nil {
		return androidRunOverride(c, runningChan, logPath)
	}
	return c.run(MobileDependency{}, runningChan, logPath)
}

// RunOnAndroid with main logic on mobile system
func (c *ConnectClient) RunOnAndroid(
	tunAdapter device.TunAdapter,
	iFaceDiscover stdnet.ExternalIFaceDiscover,
	networkChangeListener listener.NetworkChangeListener,
	dnsAddresses []netip.AddrPort,
	dnsReadyListener dns.ReadyListener,
	stateFilePath string,
	cacheDir string,
) error {
	notifier := tunnelnotifier.New(networkChangeListener, nil)
	defer notifier.Close()

	// in case of non Android os these variables will be nil
	mobileDependency := MobileDependency{
		TunAdapter:            tunAdapter,
		IFaceDiscover:         iFaceDiscover,
		NetworkChangeListener: notifier,
		HostDNSAddresses:      dnsAddresses,
		DnsReadyListener:      dnsReadyListener,
		StateFilePath:         stateFilePath,
		TempDir:               cacheDir,
	}
	return c.run(mobileDependency, nil, "")
}

func (c *ConnectClient) RunOniOS(
	fileDescriptor int32,
	networkChangeListener listener.NetworkChangeListener,
	dnsManager dns.IosDnsManager,
	stateFilePath string,
	cacheDir string,
	logFilePath string,
) error {
	// Set GC percent to 5% to reduce memory usage as iOS only allows 50MB of memory for the extension.
	debug.SetGCPercent(5)

	notifier := tunnelnotifier.New(networkChangeListener, dnsManager)
	defer notifier.Close()

	mobileDependency := MobileDependency{
		FileDescriptor:        fileDescriptor,
		NetworkChangeListener: notifier,
		DnsManager:            notifier,
		StateFilePath:         stateFilePath,
		TempDir:               cacheDir,
	}
	return c.run(mobileDependency, nil, logFilePath)
}

func (c *ConnectClient) run(mobileDependency MobileDependency, runningChan chan struct{}, logPath string) error {
	// Mark the loop as started and signal exit on return so Stop can wait for
	// the loop to finish (and skip the wait if the loop never ran).
	c.runStarted.Store(true)
	defer c.runOnce.Do(func() { close(c.runExited) })

	defer func() {
		if r := recover(); r != nil {
			rec := c.statusRecorder
			if rec != nil {
				rec.PublishEvent(
					cProto.SystemEvent_CRITICAL, cProto.SystemEvent_SYSTEM,
					"panic occurred",
					"The Netbranch service panicked. Please restart the service and submit a bug report with the client logs.",
					nil,
				)
			}

			log.Panicf("Panic occurred: %v, stack trace: %s", r, string(debug.Stack()))
		}
	}()

	// Stop metrics push on exit
	defer func() {
		if c.clientMetrics != nil {
			c.clientMetrics.StopPush()
		}
	}()

	log.Infof("starting NetBranch client version %s on %s/%s", version.NetbranchVersion(), runtime.GOOS, runtime.GOARCH)

	nbnet.Init()
	if c.netMgrWhenUsed {
		c.netMgr = NetEventsFor(c.config, c.netMgr)
	}

	// Initialize metrics once at startup (always active for debug bundles)
	if c.clientMetrics == nil {
		agentInfo := metrics.AgentInfo{
			DeploymentType: metrics.DeploymentTypeUnknown,
			Version:        version.NetbranchVersion(),
			OS:             runtime.GOOS,
			Arch:           runtime.GOARCH,
		}
		c.clientMetrics = metrics.NewClientMetrics(agentInfo)
		log.Debugf("initialized client metrics")

		// Start metrics push if enabled (uses daemon context, persists across engine restarts)
		if metrics.IsMetricsPushEnabled() {
			c.clientMetrics.StartPush(c.ctx, metrics.PushConfigFromEnv())
		}
	}

	backOff := &backoff.ExponentialBackOff{
		InitialInterval:     time.Second,
		RandomizationFactor: 1,
		Multiplier:          1.7,
		MaxInterval:         15 * time.Second,
		MaxElapsedTime:      3 * 30 * 24 * time.Hour, // 3 months
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}

	state := CtxGetState(c.ctx)
	defer func() {
		s, err := state.Status()
		if err != nil || s != StatusNeedsLogin {
			state.Set(StatusIdle)
		}
	}()

	wrapErr := state.Wrap
	myPrivateKey, err := wgtypes.ParseKey(c.config.PrivateKey)
	if err != nil {
		log.Errorf("failed parsing Wireguard key: %s", err)
		return wrapErr(err)
	}

	if c.config.ManagementURL == nil || c.config.ManagementURL.Scheme != "https" {
		return wrapErr(portal.ErrSite)
	}

	publicSSHKey, err := ssh.GeneratePublicKey([]byte(c.config.SSHKey))
	if err != nil {
		return err
	}

	// path stays alongside the manager because the engine derives StateDir
	// from it; an in-memory client leaves it empty.
	var path string
	var stateManager *statemanager.Manager
	switch {
	case c.inMemoryState:
		log.Debugf("client state is kept in memory")
		stateManager = statemanager.NewInMemory()
	case runtime.GOOS == "ios" || runtime.GOOS == "android":
		// On mobile, use the provided state file path directly
		if !fileExists(mobileDependency.StateFilePath) {
			if err := createFile(mobileDependency.StateFilePath); err != nil {
				log.Errorf("failed to create state file: %v", err)
				// we are not exiting as we can run without the state manager
			}
		}
		path = mobileDependency.StateFilePath
		stateManager = statemanager.New(path)
	default:
		sm := profilemanager.NewServiceManager("")
		path = sm.GetStatePath()
		stateManager = statemanager.New(path)
	}
	stateManager.RegisterState(&sshconfig.ShutdownState{})

	if c.updateManager != nil {
		c.updateManager.CheckUpdateSuccess(c.ctx)
	}

	inst := installer.New()
	if err := inst.CleanUpInstallerFiles(); err != nil {
		log.Errorf("failed to clean up temporary installer file: %v", err)
	}

	defer func() {
		c.statusRecorder.SetSessionExpiresAt(time.Time{})
		c.statusRecorder.ClientStop()
	}()
	var proofWindow *proofReconnectWindow
	checkProof := func(attempt bool) error {
		if err := c.ctx.Err(); err != nil {
			return backoff.Permanent(err)
		}
		if proofWindow != nil && !proofWindow.permit(attempt) {
			state.Set(StatusNeedsLogin)
			return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "peer proof recovery deadline elapsed"))
		}
		return nil
	}
	operation := func() error {
		// if context cancelled we not start new backoff cycle
		if c.ctx.Err() != nil {
			return nil
		}

		if err := checkProof(true); err != nil {
			return err
		}
		if c.updateManager != nil {
			c.updateManager.ResetMode()
		}

		// suspend connection attempts while the OS reports no usable network
		if waited, err := c.netMgr.Wait(c.ctx); err != nil {
			return nil
		} else if waited {
			backOff.Reset()
		}

		if err := checkProof(false); err != nil {
			return err
		}
		state.Set(StatusConnecting)

		engineCtx, cancel := context.WithCancel(c.ctx)
		defer func() {
			_, err := state.Status()
			c.statusRecorder.MarkManagementDisconnected(err)
			c.statusRecorder.CleanLocalPeerState()
			cancel()
		}()

		// Daemon startup and transport retries can bypass the interactive
		// login probe. Recheck the installed origin and resolve any interrupted
		// operation before asking for the peer map.
		var site *portal.Site
		if c.browserGeneration == "" {
			var loadErr error
			site, loadErr = portal.Load(engineCtx, c.config.ManagementURL.String())
			if loadErr != nil {
				return backoff.Permanent(wrapErr(loadErr))
			}
		}
		log.Debugf("connecting to the Management service %s", c.config.ManagementURL.Host)
		mgmClient, err := mgm.NewClient(engineCtx, c.config.ManagementURL.Host, myPrivateKey, true,
			mgm.WithNetEvents(c.netMgr), c.config.ManagementAuthKeyOption())
		if err != nil {
			// On daemon shutdown / Down() the parent context is cancelled
			// and the dial fails with "context canceled". Wrapping that
			// into state would leave the snapshot stuck at Connecting+err
			// until the backoff loop wakes up — instead let the operation
			// return cleanly so the deferred state.Set(StatusIdle) takes
			// effect on the next iteration.
			if c.ctx.Err() != nil {
				return nil
			}
			return wrapErr(gstatus.Errorf(codes.FailedPrecondition, "failed connecting to Management Service : %s", err))
		}
		mgmNotifier := statusRecorderToMgmConnStateNotifier(c.statusRecorder)
		mgmClient.SetConnStateListener(mgmNotifier)

		// Update metrics with actual deployment type after connection
		deploymentType := metrics.DetermineDeploymentType(mgmClient.GetServerURL())
		agentInfo := metrics.AgentInfo{
			DeploymentType: deploymentType,
			Version:        version.NetbranchVersion(),
			OS:             runtime.GOOS,
			Arch:           runtime.GOARCH,
		}
		c.clientMetrics.UpdateAgentInfo(agentInfo, myPrivateKey.PublicKey().String())

		log.Debugf("connected to the Management service %s", c.config.ManagementURL.Host)
		defer func() {
			if err = mgmClient.Close(); err != nil {
				log.Warnf("failed to close the Management service client %v", err)
			}
		}()

		if site != nil {
			if err := mgmClient.ReconcileMutation(site.OperationContext(engineCtx, time.Time{})); err != nil {
				return backoff.Permanent(wrapErr(err))
			}

		}
		// connect (just a connection, no stream yet) and login to Management Service to get an initial global Netbranch config
		if err := checkProof(false); err != nil {
			return err
		}
		loginStarted := time.Now()
		loginResp, err := loginToManagement(engineCtx, mgmClient, publicSSHKey, c.config, c.browserGeneration)
		if err != nil {
			c.clientMetrics.RecordLoginDuration(engineCtx, time.Since(loginStarted), false)
			log.Debug(err)
			if requiresPeerLogin(err) {
				state.Set(StatusNeedsLogin)
				c.runCancel()
				return backoff.Permanent(err)
			}
			return wrapErr(err)
		}
		if err := checkProof(false); err != nil {
			return err
		}
		if proofWindow != nil && proofWindow.direct {
			if loginResp.GetEndpointPolicy() != 1 {
				state.Set(StatusNeedsLogin)
				return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "peer proof policy changed"))
			}
			// Recovered proof is not interactive renewal. While recovering the
			// fresh map, the earlier absolute/suspend-aware bound still applies.
			cutoff := proofWindow.cutoffNow()
			if cutoff.IsZero() || !loginResp.GetSessionExpiresAt().IsValid() {
				state.Set(StatusNeedsLogin)
				return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "peer proof recovery deadline elapsed"))
			}
			if loginResp.GetSessionExpiresAt().AsTime().After(cutoff) {
				loginResp.SessionExpiresAt = timestamppb.New(cutoff)
			}
		}
		lease := newPeerLease()
		if loginResp.GetEndpointPolicy() > 1 || loginResp.GetEndpointPolicy() != 0 && loginResp.GetPolicyExpiresAt() <= 0 {
			return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "unsupported endpoint policy"))
		}
		lease.browser = runtime.GOOS == "js" && runtime.GOARCH == "wasm" && c.browserGeneration != ""
		lease.direct = loginResp.GetEndpointPolicy() == 1
		lease.local = myPrivateKey.PublicKey().String()
		if !lease.authorizeNow(loginResp.GetSessionExpiresAt(), loginResp.GetPolicyExpiresAt(), true) {
			state.Set(StatusNeedsLogin)
			return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "missing or invalid peer lease"))
		}
		if err := lease.openGuard(c.config.WgIface, netstack.IsEnabled() || c.config.DisableFirewall); err != nil {
			return backoff.Permanent(fmt.Errorf("protect online peer policy: %w", err))
		}
		defer lease.close()
		go lease.watch(engineCtx, cancel)
		c.clientMetrics.RecordLoginDuration(engineCtx, time.Since(loginStarted), true)
		c.statusRecorder.MarkManagementConnected()

		if metricsConfig := loginResp.GetNetbranchConfig().GetMetrics(); metricsConfig != nil {
			c.clientMetrics.UpdatePushFromMgm(c.ctx, metricsConfig.GetEnabled())
		}

		localPeerState := peer.LocalPeerState{
			IP:              loginResp.GetPeerConfig().GetAddress(),
			PubKey:          myPrivateKey.PublicKey().String(),
			KernelInterface: device.WireGuardModuleIsLoaded() && !netstack.IsEnabled(),
			FQDN:            loginResp.GetPeerConfig().GetFqdn(),
		}
		c.statusRecorder.UpdateLocalPeerState(localPeerState)

		signalURL := fmt.Sprintf("%s://%s",
			strings.ToLower(loginResp.GetNetbranchConfig().GetSignal().GetProtocol().String()),
			loginResp.GetNetbranchConfig().GetSignal().GetUri(),
		)

		c.statusRecorder.UpdateSignalAddress(signalURL)

		c.statusRecorder.MarkSignalDisconnected(nil)
		defer func() {
			_, err := state.Status()
			c.statusRecorder.MarkSignalDisconnected(err)
		}()

		// with the global Netbranch config in hand connect (just a connection, no stream yet) Signal
		signalClient, err := connectToSignal(engineCtx, loginResp.GetNetbranchConfig(), myPrivateKey, c.authKey(), c.netMgr)
		if err != nil {
			log.Error(err)
			return wrapErr(err)
		}
		defer func() {
			err = signalClient.Close()
			if err != nil {
				log.Warnf("failed closing Signal service client %v", err)
			}
		}()

		signalNotifier := statusRecorderToSignalConnStateNotifier(c.statusRecorder)
		signalClient.SetConnStateListener(signalNotifier)

		c.statusRecorder.MarkSignalConnected()

		relayURLs, token := parseRelayInfo(loginResp)
		if override, ok := peer.OverrideRelayURLs(); ok {
			log.Infof("overriding relay URLs from %s: %v", peer.EnvKeyNBHomeRelayServers, override)
			relayURLs = override
		}
		peerConfig := loginResp.GetPeerConfig()

		engineConfig, err := createEngineConfig(myPrivateKey, c.config, peerConfig, logPath)
		if err != nil {
			log.Error(err)
			return wrapErr(err)
		}
		engineConfig.TempDir = mobileDependency.TempDir
		engineConfig.CertStore.ProfileOwner = c.profileOwner
		engineConfig.CertStore.OwnerUnknown = c.profileOwnerUnknown
		// Leave StateDir empty when there is no state path so a disk-backed
		// syncstore falls back to os.TempDir() instead of filepath.Dir("") == ".".
		if path != "" {
			engineConfig.StateDir = filepath.Dir(path)
		}

		relayManager := relayClient.NewManager(engineCtx, relayURLs, myPrivateKey.PublicKey().String(), engineConfig.MTU,
			relayClient.WithNetEvents(c.netMgr), relayClient.WithAuthKey(c.authKey()))
		c.statusRecorder.SetRelayMgr(relayManager)
		if len(relayURLs) > 0 {
			if authToken := loginResp.GetNetbranchConfig().GetAuthToken(); len(authToken) > 0 {
				if err := relayManager.UpdateAuthToken(authToken); err != nil {
					return wrapErr(err)
				}
			} else if token != nil {
				if err := relayManager.UpdateToken(token); err != nil {
					log.Errorf("failed to update token: %s", err)
					return wrapErr(err)
				}
			}
			log.Infof("connecting to the Relay service(s): %s", strings.Join(relayURLs, ", "))
			if err = relayManager.Serve(); err != nil {
				log.Error(err)
			}
		}

		checks := loginResp.GetChecks()

		c.engineMutex.Lock()
		engine := NewEngine(engineCtx, cancel, engineConfig, EngineServices{
			SignalClient:   signalClient,
			MgmClient:      mgmClient,
			RelayManager:   relayManager,
			StatusRecorder: c.statusRecorder,
			Checks:         checks,
			StateManager:   stateManager,
			UpdateManager:  c.updateManager,
			ClientMetrics:  c.clientMetrics,
			MetricsCtx:     c.ctx,
			NetMgr:         c.netMgr,
		}, mobileDependency)
		engine.lease = lease
		engine.SetSyncResponsePersistence(c.persistSyncResponse)
		c.engine = engine
		c.engineMutex.Unlock()

		if err := engine.Start(loginResp.GetNetbranchConfig(), c.config.ManagementURL); err != nil {
			log.Errorf("error while starting Netbranch Connection Engine: %s", err)
			return wrapErr(err)
		}

		// Seed the session-expiry deadline from the LoginResponse. Subsequent
		// changes flow in through SyncResponse and are applied in handleSync.
		engine.ApplySessionDeadline(loginResp.GetSessionExpiresAt())

		installed := lease.waitForInstallation(engineCtx)
		if installed && checkProof(false) != nil {
			lease.close()
			cancel()
			installed = false
		}
		if installed {
			proofWindow = nil
			log.Infof("Netbranch engine started, the IP is: %s", peerConfig.GetAddress())
			state.Set(StatusConnected)
		}
		if installed && runningChan != nil {
			select {
			case <-runningChan:
			default:
				close(runningChan)
			}
		}

		<-engineCtx.Done()

		c.engineMutex.Lock()
		c.engine = nil
		c.engineMutex.Unlock()

		log.Infof("ensuring wg interface is removed, Netbranch engine context cancelled")

		if err := engine.Stop(); err != nil {
			log.Errorf("Failed to stop engine: %v", err)
		}
		c.statusRecorder.ClientTeardown()

		// Do not restart the exponential retry budget after an engine that
		// never installed a current map (e.g. prolonged writer outage).
		if installed {
			backOff.Reset()
		}

		log.Info("stopped NetBranch client")

		if lease.remainingNow() == 0 {
			if next := lease.newProofReconnectWindow(); c.ctx.Err() == nil && next != nil {
				if proofWindow == nil {
					proofWindow = next
				}
				return errors.New("online policy timed out, requiring a new peer proof and map")
			}
			state.Set(StatusNeedsLogin)
			return backoff.Permanent(gstatus.Error(codes.PermissionDenied, "peer lease expired"))
		}
		if _, err := state.Status(); errors.Is(err, ErrResetConnection) {
			return err
		}

		return nil
	}

	c.statusRecorder.ClientStart()
	// Wrap the backoff with c.ctx so Down()/actCancel propagates into the
	// inter-attempt sleep — otherwise a 15s MaxInterval can keep the retry
	// loop alive long after the caller asked to give up, leaving the
	// status stream stuck at Connecting.
	err = backoff.Retry(operation, backoff.WithContext(backOff, c.ctx))
	if err != nil {
		// Once the client context is cancelled backoff.WithContext surfaces the
		// bare context error, and any attempt torn down mid-flight reports the
		// same. That cancellation is the caller asking us to stop (Stop, Down or
		// an engine restart), so exit cleanly instead of handing back a failure
		// the caller would have to distinguish from a real one.
		if c.ctx.Err() != nil && errors.Is(err, context.Canceled) {
			log.Info("exiting client retry loop, context cancelled")
			return nil
		}

		log.Debugf("exiting client retry loop due to unrecoverable error: %s", err)
		if requiresPeerLogin(err) {
			state.Set(StatusNeedsLogin)
			c.runCancel()
		}
		return err
	}
	return nil
}

// Peer proof cannot recover a retired or expired binding. Stop the retry
// loop so the daemon exposes NeedsLogin to its foreground credential owner.
// A transport outage must never turn into an interactive sign-in request.
func requiresPeerLogin(err error) bool {
	switch gstatus.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated:
		return true
	default:
		return false
	}
}

// authKey returns the key signing the Signal and Relay proofs, or nil when the profile has no
// usable one, in which case Management sends no auth token either.
func (c *ConnectClient) authKey() ed25519.PrivateKey {
	key, err := c.config.AuthSigningKey()
	if err != nil {
		log.Debugf("no usable peer auth key: %v", err)
		return nil
	}
	return key
}

func parseRelayInfo(loginResp *mgmProto.LoginResponse) ([]string, *hmac.Token) {
	relayCfg := loginResp.GetNetbranchConfig().GetRelay()
	if relayCfg == nil {
		return nil, nil
	}

	token := &hmac.Token{
		Payload:   relayCfg.GetTokenPayload(),
		Signature: relayCfg.GetTokenSignature(),
	}

	return relayCfg.GetUrls(), token
}

func (c *ConnectClient) Engine() *Engine {
	if c == nil {
		return nil
	}
	var e *Engine
	c.engineMutex.Lock()
	e = c.engine
	c.engineMutex.Unlock()
	return e
}

// GetLatestSyncResponse returns the latest sync response from the engine.
func (c *ConnectClient) GetLatestSyncResponse() (*mgmProto.SyncResponse, error) {
	engine := c.Engine()
	if engine == nil {
		return nil, errors.New("engine is not initialized")
	}

	syncResponse, err := engine.GetLatestSyncResponse()
	if err != nil {
		return nil, fmt.Errorf("get latest sync response: %w", err)
	}

	if syncResponse == nil {
		return nil, errors.New("sync response is not available")
	}

	return syncResponse, nil
}

// SetLogLevel sets the log level for the firewall manager if the engine is running.
func (c *ConnectClient) SetLogLevel(level log.Level) {
	engine := c.Engine()
	if engine == nil {
		return
	}

	fwManager := engine.GetFirewallManager()
	if fwManager != nil {
		fwManager.SetLogLevel(level)
	}
}

// Status returns the current client status
func (c *ConnectClient) Status() StatusType {
	if c == nil {
		return StatusIdle
	}
	status, err := CtxGetState(c.ctx).Status()
	if err != nil {
		return StatusIdle
	}

	return status
}

func (c *ConnectClient) Stop() error {
	c.runCancel()
	if c.runStarted.Load() {
		<-c.runExited
	}
	return nil
}

// SetSyncResponsePersistence enables or disables sync response persistence.
// When enabled, the last received sync response will be stored and can be retrieved
// through the Engine's GetLatestSyncResponse method. When disabled, any stored
// sync response will be cleared.
func (c *ConnectClient) SetSyncResponsePersistence(enabled bool) {
	c.engineMutex.Lock()
	c.persistSyncResponse = enabled
	c.engineMutex.Unlock()

	engine := c.Engine()
	if engine != nil {
		engine.SetSyncResponsePersistence(enabled)
	}
}

// createEngineConfig converts configuration received from Management Service to EngineConfig
func createEngineConfig(key wgtypes.Key, config *profilemanager.Config, peerConfig *mgmProto.PeerConfig, logPath string) (*EngineConfig, error) {
	nm := false
	if config.NetworkMonitor != nil {
		nm = *config.NetworkMonitor
	}
	wgAddr, err := wgaddr.ParseWGAddress(peerConfig.Address)
	if err != nil {
		return nil, fmt.Errorf("parse overlay address %q: %w", peerConfig.Address, err)
	}

	if !config.DisableIPv6 {
		if err := wgAddr.SetIPv6FromCompact(peerConfig.GetAddressV6()); err != nil {
			log.Warn(err)
		}
	}

	mlkemEnabled, mlkemStrict := config.MLKEMInEffect()

	engineConf := &EngineConfig{
		WgIfaceName:                   config.WgIface,
		WgAddr:                        wgAddr,
		IFaceBlackList:                config.IFaceBlackList,
		DisableIPv6Discovery:          config.DisableIPv6Discovery,
		WgPrivateKey:                  key,
		WgPort:                        config.WgPort,
		NetworkMonitor:                nm,
		SSHKey:                        []byte(config.SSHKey),
		NATExternalIPs:                config.NATExternalIPs,
		CustomDNSAddress:              config.CustomDNSAddress,
		RosenpassEnabled:              config.RosenpassEnabled,
		RosenpassPermissive:           config.RosenpassPermissive,
		ServerSSHAllowed:              util.ReturnBoolWithDefaultFalse(config.ServerSSHAllowed),
		RemoteJobsAllowed:             util.ReturnBoolWithDefaultFalse(config.RemoteJobsAllowed),
		ServerVNCAllowed:              config.ServerVNCAllowed != nil && *config.ServerVNCAllowed,
		DisableVNCApproval:            config.DisableVNCApproval,
		EnableSSHRoot:                 config.EnableSSHRoot,
		EnableSSHSFTP:                 config.EnableSSHSFTP,
		EnableSSHLocalPortForwarding:  config.EnableSSHLocalPortForwarding,
		EnableSSHRemotePortForwarding: config.EnableSSHRemotePortForwarding,
		DisableSSHAuth:                config.DisableSSHAuth,
		DNSRouteInterval:              config.DNSRouteInterval,
		ForceRelay:                    config.ForceRelayInEffect(),
		MLKEMEnabled:                  mlkemEnabled,
		MLKEMStrict:                   mlkemStrict,

		DisableClientRoutes: config.DisableClientRoutes,
		DisableServerRoutes: config.DisableServerRoutes || config.BlockInbound,
		DisableDNS:          config.DisableDNS,
		DisableFirewall:     config.DisableFirewall,
		BlockLANAccess:      config.BlockLANAccess,
		BlockInbound:        config.BlockInbound,
		DisableIPv6:         config.DisableIPv6,
		SyncMessageVersion:  config.SyncMessageVersion,

		LazyConnection: lazyconn.ParseState(config.LazyConnection),

		PQMLKEMFloor: pqFloorFromProto(peerConfig.GetPqMlkemMode()),

		CertStore: certStoreConfig(config),

		MTU:     selectMTU(config.MTU, peerConfig.Mtu),
		LogPath: logPath,

		ProfileConfig: config,
	}

	if config.PreSharedKey != "" {
		preSharedKey, err := wgtypes.ParseKey(config.PreSharedKey)
		if err != nil {
			return nil, err
		}
		engineConf.PreSharedKey = &preSharedKey
	}

	port, err := freePort(config.WgPort)
	if err != nil {
		return nil, err
	}
	if port != config.WgPort {
		log.Infof("using %d as wireguard port: %d is in use", port, config.WgPort)
	}
	engineConf.WgPort = port

	return engineConf, nil
}

// certStoreConfig reads where certificate posture finds certificates from the daemon's
// environment, NB_CERT_STORE_DIR and NB_CERT_PKCS11_URI with NB_TPM_PIN. The profile
// config fields that once held them are ignored, and a value left there is reported
// once, so a setup relying on it does not silently stop proving.
func certStoreConfig(config *profilemanager.Config) certproof.Config {
	if config.CertStoreDir != "" || config.CertPKCS11URI != "" {
		legacyCertConfigOnce.Do(func() {
			log.Warnf("certificate posture: CertStoreDir and CertPKCS11URI in the profile config are ignored, set %s and %s in the daemon's environment instead",
				certproof.StoreDirEnv, certproof.PKCS11URIEnv)
		})
	}
	return certproof.Config{PKCS11: certproof.PKCS11FromEnv()}
}

var legacyCertConfigOnce sync.Once

func selectMTU(localMTU uint16, peerMTU int32) uint16 {
	var finalMTU uint16 = iface.DefaultMTU
	if localMTU > 0 {
		finalMTU = localMTU
	} else if peerMTU > 0 {
		finalMTU = uint16(peerMTU)
	}

	// Set global DNS MTU
	dns.SetCurrentMTU(finalMTU)

	return finalMTU
}

// connectToSignal creates Signal Service client and established a connection
func connectToSignal(ctx context.Context, wtConfig *mgmProto.NetbranchConfig, ourPrivateKey wgtypes.Key, authKey ed25519.PrivateKey, netMgr *netevents.Manager) (*signal.GrpcClient, error) {
	var sigTLSEnabled bool
	if wtConfig.Signal.Protocol == mgmProto.HostConfig_HTTPS {
		sigTLSEnabled = true
	} else {
		sigTLSEnabled = false
	}

	signalClient, err := signal.NewClient(ctx, wtConfig.Signal.Uri, ourPrivateKey, sigTLSEnabled,
		signal.WithNetEvents(netMgr), signal.WithAuthKey(authKey))
	if err != nil {
		log.Errorf("error while connecting to the Signal Exchange Service %s: %s", wtConfig.Signal.Uri, err)
		return nil, gstatus.Errorf(codes.FailedPrecondition, "failed connecting to Signal Service : %s", err)
	}
	signalClient.UpdateAuthToken(wtConfig.GetAuthToken())

	return signalClient, nil
}

// loginToManagement creates Management ServiceDependencies client, establishes a connection, logs-in and gets a global Netbranch config (signal, turn, stun hosts, etc)
func loginToManagement(ctx context.Context, client mgm.Client, pubSSHKey []byte, config *profilemanager.Config, browserGeneration string) (*mgmProto.LoginResponse, error) {
	sysInfo := system.GetInfo(ctx)
	sysInfo.SetFlags(
		config.RosenpassEnabled,
		config.RosenpassPermissive,
		config.ServerSSHAllowed,
		config.ServerVNCAllowed,
		config.DisableClientRoutes,
		config.DisableServerRoutes,
		config.DisableDNS,
		config.DisableFirewall,
		config.BlockLANAccess,
		config.BlockInbound,
		config.DisableIPv6,
		config.SyncMessageVersion,
		config.EnableSSHRoot,
		config.EnableSSHSFTP,
		config.EnableSSHLocalPortForwarding,
		config.EnableSSHRemotePortForwarding,
		config.DisableSSHAuth,
		config.RemoteJobsAllowed,
	)
	// The Management floor arrives with this login, so report the local mode; the engine
	// reports the mode it runs once it starts.
	local := pqkem.ModeOf(config.MLKEMInEffect())
	sysInfo.SetPQMLKEM(local.Enabled(), local.Strict())
	if runtime.GOOS == "js" && runtime.GOARCH == "wasm" {
		// This is the existing encrypted Login RPC, including on reconnect.
		return client.Register("", browserGeneration, sysInfo, pubSSHKey, config.DNSLabels)
	}
	return client.Login(sysInfo, pubSSHKey, config.DNSLabels)
}

func statusRecorderToMgmConnStateNotifier(statusRecorder *peer.Status) mgm.ConnStateNotifier {
	var sri interface{} = statusRecorder
	mgmNotifier, _ := sri.(mgm.ConnStateNotifier)
	return mgmNotifier
}

func statusRecorderToSignalConnStateNotifier(statusRecorder *peer.Status) signal.ConnStateNotifier {
	var sri interface{} = statusRecorder
	notifier, _ := sri.(signal.ConnStateNotifier)
	return notifier
}

// freePort attempts to determine if the provided port is available, if not it will ask the system for a free port.
func freePort(initPort int) (int, error) {
	addr := net.UDPAddr{Port: initPort}

	conn, err := net.ListenUDP("udp", &addr)
	if err == nil {
		returnPort := conn.LocalAddr().(*net.UDPAddr).Port
		closeConnWithLog(conn)
		return returnPort, nil
	}

	// if the port is already in use, ask the system for a free port
	addr.Port = 0
	conn, err = net.ListenUDP("udp", &addr)
	if err != nil {
		return 0, fmt.Errorf("unable to get a free port: %v", err)
	}

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0, errors.New("wrong address type when getting a free port")
	}
	closeConnWithLog(conn)
	return udpAddr.Port, nil
}

func closeConnWithLog(conn *net.UDPConn) {
	startClosing := time.Now()
	err := conn.Close()
	if err != nil {
		log.Warnf("closing probe port %d failed: %v. NetBranch will still attempt to use this port for connection.", conn.LocalAddr().(*net.UDPAddr).Port, err)
	}
	if time.Since(startClosing) > time.Second {
		log.Warnf("closing the testing port %d took %s. Usually it is safe to ignore, but continuous warnings may indicate a problem.", conn.LocalAddr().(*net.UDPAddr).Port, time.Since(startClosing))
	}
}
