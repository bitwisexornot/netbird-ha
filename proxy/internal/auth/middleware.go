package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/proxy/internal/proxy"
	"github.com/netbirdio/netbird/proxy/internal/restrict"
	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/proxy/web"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// errValidationUnavailable indicates that session validation failed due to
// an infrastructure error (e.g. gRPC unavailable), not an invalid token.
var errValidationUnavailable = errors.New("session validation unavailable")

type authenticator interface {
	Authenticate(ctx context.Context, in *proto.AuthenticateRequest, opts ...grpc.CallOption) (*proto.AuthenticateResponse, error)
}

// A private request can spend at most five seconds asking Management for a fresh decision.
const tunnelValidationTimeout = 5 * time.Second

// SessionValidator checks current tunnel peer access with Management.
type SessionValidator interface {
	ValidateTunnelPeer(ctx context.Context, in *proto.ValidateTunnelPeerRequest, opts ...grpc.CallOption) (*proto.ValidateTunnelPeerResponse, error)
}

// Scheme defines an authentication mechanism for a domain.
type Scheme interface {
	Type() auth.Method
	// Authenticate checks the request and determines whether it represents
	// an authenticated user. An empty token indicates an unauthenticated
	// request; optionally, promptData may be returned for the login UI.
	// An error indicates an infrastructure failure (e.g. gRPC unavailable).
	Authenticate(*http.Request) (token, promptData string, err error)
}

// DomainConfig holds the authentication and restriction settings for a protected domain.
type DomainConfig struct {
	Schemes           []Scheme
	SessionPublicKey  ed25519.PublicKey
	SessionExpiration time.Duration
	AccountID         types.AccountID
	ServiceID         types.ServiceID
	IPRestrictions    *restrict.Filter
	// Private routes the domain through ValidateTunnelPeer; a refusal is
	// 404, 403 or 401 as privateDenyStatus decides.
	Private bool
	// AllowedGroups preserves the tunnel policy snapshot. Management authorizes
	// private peers. A public PIN or password cookie carries no group identity.
	AllowedGroups map[string]struct{}
	// TargetResolver pins the target and access action used by this auth snapshot.
	TargetResolver *proxy.TargetResolver
}

// DomainOption configures a domain authentication snapshot.
type DomainOption func(*DomainConfig) error

// WithTargetResolver attaches an immutable target-routing snapshot to a domain.
func WithTargetResolver(resolver *proxy.TargetResolver) DomainOption {
	return func(config *DomainConfig) error {
		if resolver == nil {
			return errors.New("target resolver is nil")
		}
		config.TargetResolver = resolver
		return nil
	}
}

type validationResult struct {
	UserID       string
	UserEmail    string
	Valid        bool
	DeniedReason string
	Groups       []string
	// GroupNames carries the human-readable display names for Groups,
	// ordered identically (positional pairing). May be shorter than
	// Groups for tokens minted before names were embedded; the consumer
	// falls back to ids for missing positions.
	GroupNames []string
}

// ResourceGateway owns the approved backend connection. It cannot fall
// through to a rewriting or retrying HTTP reverse proxy.
type ResourceGateway interface {
	Serve(http.ResponseWriter, *http.Request, string, string, netip.Addr, string, func() bool) (bool, int)
}

// SetResourceGateway installs the private gateway before serving traffic.
func (mw *Middleware) SetResourceGateway(g ResourceGateway) { mw.resource = g }

// Middleware applies per-domain authentication and IP restriction checks.
type Middleware struct {
	domainsMux       sync.RWMutex
	domains          map[string]DomainConfig
	logger           *log.Logger
	resource         ResourceGateway
	sessionValidator SessionValidator
	geo              restrict.GeoResolver
	credentials      *credentialLimiter
}

// NewMiddleware creates a proxy guard. Private routes require a tunnel peer validator.
func NewMiddleware(logger *log.Logger, sessionValidator SessionValidator, geo restrict.GeoResolver) *Middleware {
	if logger == nil {
		logger = log.StandardLogger()
	}
	return &Middleware{
		domains:          make(map[string]DomainConfig),
		logger:           logger,
		sessionValidator: sessionValidator,
		geo:              geo,
		credentials:      newCredentialLimiter(),
	}
}

// Protect wraps next with per-domain authentication and IP restriction checks.
// Requests whose Host is not registered pass through unchanged.
func (mw *Middleware) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}

		config, exists := mw.getDomainConfig(host)
		mw.logger.Debugf("checking authentication for host: %s, exists: %t", host, exists)
		if !exists {
			next.ServeHTTP(w, r)
			return
		}

		if hasOIDCScheme(config.Schemes) {
			mw.denyForbidden(w, r, config)
			return
		}
		// enforce account id for requests routed through the embedded client
		capturedData := proxy.CapturedDataFromContext(r.Context())
		if capturedData != nil && capturedData.GetAccountID() != "" && capturedData.GetAccountID() != config.AccountID {
			if config.Private {
				// Another account's peer: outside this service's network.
				denyPrivate(w, r, http.StatusNotFound)
				return
			}
			mw.denyForbidden(w, r, config)
			return
		}
		// Set account and service IDs in captured data for access logging.
		setCapturedIDs(r, config)

		if !mw.checkIPRestrictions(w, r, config) {
			return
		}

		resolvedRequest, handled := mw.handleTargetAccess(w, r, config, next)
		if handled {
			return
		}
		r = resolvedRequest

		// Private services bypass operator schemes and gate on tunnel peer.
		if config.Private {
			forwarded, status := mw.tryTunnelPeer(w, r, host, config, next)
			if !forwarded {
				denyPrivate(w, r, status)
			}
			return
		}

		// Domains with no authentication schemes pass through after IP checks.
		if len(config.Schemes) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		if mw.forwardWithSessionCookie(w, r, host, config, next) {
			return
		}

		if mw.forwardWithHeaderAuth(w, r, config, next) {
			return
		}

		mw.authenticateWithSchemes(w, r, host, config)
	})
}

func (mw *Middleware) handleTargetAccess(w http.ResponseWriter, r *http.Request, config DomainConfig, next http.Handler) (*http.Request, bool) {
	if config.TargetResolver == nil {
		return r, false
	}
	resolvedRequest, action, err := config.TargetResolver.ResolveRequest(r)
	if err != nil {
		mw.rejectUnsafePath(w, r, err)
		return r, true
	}
	r = resolvedRequest
	switch action {
	case proxy.AccessActionInherit:
		return r, false
	case proxy.AccessActionBypass:
		if config.Private {
			mw.logger.Error("private domain reached a bypass target; denying")
			denyPrivate(w, r, mw.privatePreAuthStatus(r))
			return r, true
		}
		markAccessAction(r, action)
		next.ServeHTTP(w, r)
	case proxy.AccessActionBlock:
		markAccessAction(r, action)
		w.Header().Set("Cache-Control", "no-store")
		mw.denyForbidden(w, r, config)
	default:
		mw.logger.Errorf("resolved unknown access action %q; denying", action)
		markAccessAction(r, action)
		w.Header().Set("Cache-Control", "no-store")
		mw.denyForbidden(w, r, config)
	}
	return r, true
}

func (mw *Middleware) rejectUnsafePath(w http.ResponseWriter, r *http.Request, err error) {
	mw.logger.WithFields(log.Fields{
		"host": r.Host,
		"path": r.URL.EscapedPath(),
	}).Debugf("rejecting request path: %v", err)
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetMetadata("access_action", "invalid_path")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Bad Request", http.StatusBadRequest)
}

func markAccessAction(r *http.Request, action proxy.AccessAction) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetMetadata("access_action", string(action))
		switch action {
		case proxy.AccessActionBypass:
			cd.SetAuthMethod("path_bypass")
		case proxy.AccessActionBlock:
			cd.SetAuthMethod("path_block")
			cd.SetOrigin(proxy.OriginAuth)
		}
	}
}

// requestIsPlainHTTP reports whether the request arrived without TLS.
// Used to gate cookie-on-plain warnings.
func requestIsPlainHTTP(r *http.Request) bool {
	return r.TLS == nil
}

// hasOIDCScheme detects a retired interactive mapping so it can be denied.
func hasOIDCScheme(schemes []Scheme) bool {
	for _, s := range schemes {
		if s.Type() == auth.MethodOIDC {
			return true
		}
	}
	return false
}

func (mw *Middleware) getDomainConfig(host string) (DomainConfig, bool) {
	mw.domainsMux.RLock()
	defer mw.domainsMux.RUnlock()
	config, exists := mw.domains[host]
	return config, exists
}

func setCapturedIDs(r *http.Request, config DomainConfig) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetAccountID(config.AccountID)
		cd.SetServiceID(config.ServiceID)
	}
}

// checkIPRestrictions validates the client IP against the domain's IP restrictions.
// Uses the resolved client IP from CapturedData (which accounts for trusted proxies)
// rather than r.RemoteAddr directly.
func (mw *Middleware) checkIPRestrictions(w http.ResponseWriter, r *http.Request, config DomainConfig) bool {
	if config.IPRestrictions == nil {
		return true
	}

	clientIP := mw.resolveClientIP(r)
	if !clientIP.IsValid() {
		mw.logger.Debugf("IP restriction: cannot resolve client address for %q, denying", r.RemoteAddr)
		mw.denyForbidden(w, r, config)
		return false
	}

	var verdict restrict.Verdict
	if types.IsOverlayOrigin(r.Context()) {
		// Geo/CrowdSec checks don't apply over the WireGuard overlay:
		// the source address is always inside the NetBird CGNAT range,
		// which is never in a GeoIP database or a CrowdSec decision
		// list. Enforcing them here would either no-op (best case) or
		// fail-closed when the geo database is missing.
		verdict = config.IPRestrictions.CheckCIDR(clientIP)
	} else {
		verdict = config.IPRestrictions.Check(clientIP, mw.geo)
	}
	if verdict == restrict.Allow {
		return true
	}

	if verdict.IsCrowdSec() {
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetMetadata("crowdsec_verdict", verdict.String())
			if config.IPRestrictions.IsObserveOnly(verdict) {
				cd.SetMetadata("crowdsec_mode", "observe")
			}
		}
	}

	if config.IPRestrictions.IsObserveOnly(verdict) {
		mw.logger.Debugf("CrowdSec observe: would block %s for %s (%s)", clientIP, r.Host, verdict)
		return true
	}

	reason := verdict.String()
	mw.blockIPRestriction(r, reason)
	mw.denyForbidden(w, r, config)
	return false
}

// denyForbidden writes a 403. A private domain refuses through denyPrivate
// instead, with the status privatePreAuthStatus picks.
func (mw *Middleware) denyForbidden(w http.ResponseWriter, r *http.Request, config DomainConfig) {
	if config.Private {
		denyPrivate(w, r, mw.privatePreAuthStatus(r))
		return
	}
	markAuthRejected(r)
	http.Error(w, "Forbidden", http.StatusForbidden)
}

// denyPrivate writes status and closes the connection, so a client refused
// before joining the overlay cannot keep retrying on the same warm socket.
// Go's HTTP/2 server turns the exact lowercase "close" token into a GOAWAY.
// A 404 renders the unknown-host error page, so the body does not reveal
// that the service exists.
func denyPrivate(w http.ResponseWriter, r *http.Request, status int) {
	markAuthRejected(r)
	h := w.Header()
	h.Set("Connection", "close")
	h.Set("Cache-Control", "no-store")
	if status != http.StatusNotFound {
		http.Error(w, http.StatusText(status), status)
		return
	}
	var requestID string
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		requestID = cd.GetRequestID()
	}
	web.ServeErrorPage(w, r, status, proxy.ServiceNotFoundTitle, proxy.ServiceNotFoundMessage, requestID,
		web.ErrorStatus{Proxy: true, Destination: false})
}

// privatePreAuthStatus is the status of a private-domain refusal made before
// ValidateTunnelPeer runs (IP restriction, blocked path): 403 for a peer in
// the account's roster, 404 for anyone outside the account's network.
func (mw *Middleware) privatePreAuthStatus(r *http.Request) int {
	lookup := TunnelLookupFromContext(r.Context())
	if lookup == nil {
		return http.StatusNotFound
	}
	clientIP := mw.resolveClientIP(r)
	if !isTunnelSourceIP(clientIP) {
		return http.StatusNotFound
	}
	_, ok := lookup(clientIP)
	if !ok {
		return http.StatusNotFound
	}
	return http.StatusForbidden
}

// privateDenyStatus maps a ValidateTunnelPeer denial to the refusal status:
// a peer outside the agent network's policies gets 401, a peer that reaches
// another private service 403, and any other peer 404, so a private service
// stays invisible to callers that cannot reach one.
func privateDenyStatus(r *http.Request, resp *proto.ValidateTunnelPeerResponse) int {
	if resp.GetDeniedReason() != "not_in_group" {
		return http.StatusNotFound
	}
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil && cd.GetAgentNetwork() {
		return http.StatusUnauthorized
	}
	if resp.GetHasPrivateAccess() {
		return http.StatusForbidden
	}
	return http.StatusNotFound
}

// markAuthRejected attributes the response to the proxy's access checks, so
// the access log does not report the rejection as the backend's. The caller
// was refused before it was identified or its request parsed, so it is not
// agent-network traffic of any user: the entry goes to the service's regular
// reverse-proxy log instead of an agent-network row with no user or provider,
// and the account's agent-network log collection setting does not apply.
func markAuthRejected(r *http.Request) {
	cd := proxy.CapturedDataFromContext(r.Context())
	if cd == nil {
		return
	}
	cd.SetOrigin(proxy.OriginAuth)
	if cd.GetAgentNetwork() {
		cd.SetAgentNetwork(false)
		cd.SetSuppressAccessLog(false)
	}
}

// resolveClientIP extracts the real client IP from CapturedData, falling back to r.RemoteAddr.
func (mw *Middleware) resolveClientIP(r *http.Request) netip.Addr {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		if ip := cd.GetClientIP(); ip.IsValid() {
			return ip
		}
	}

	clientIPStr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if clientIPStr == "" {
		clientIPStr = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(clientIPStr)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// blockIPRestriction sets captured data fields for an IP-restriction block event.
func (mw *Middleware) blockIPRestriction(r *http.Request, reason string) {
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetAuthMethod(reason)
	}
	mw.logger.Debugf("IP restriction: %s for %s", reason, r.RemoteAddr)
}

// forwardWithSessionCookie checks for a valid session cookie and, if found,
// sets the user identity on the request context and forwards to the next handler.
func (mw *Middleware) forwardWithSessionCookie(w http.ResponseWriter, r *http.Request, host string, config DomainConfig, next http.Handler) bool {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil {
		return false
	}
	userID, email, method, groups, groupNames, err := auth.ValidateSessionJWT(cookie.Value, host, config.SessionPublicKey)
	if err != nil {
		return false
	}

	// Header auth is checked per request against the mapping's hashes and mints
	// no session, so a header-method token can only predate that. Honouring it
	// would keep a rotated credential working until the token expired.
	if method != auth.MethodPIN.String() && method != auth.MethodPassword.String() {
		return false
	}
	if !slices.ContainsFunc(config.Schemes, func(s Scheme) bool { return s.Type().String() == method }) {
		mw.logger.WithField("host", host).
			Debug("ignoring cookie for a disabled authentication method")
		return false
	}

	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetUserID(userID)
		cd.SetUserEmail(email)
		cd.SetUserGroups(groups)
		cd.SetUserGroupNames(groupNames)
		cd.SetAuthMethod(method)
	}
	next.ServeHTTP(w, r)
	return true
}

// tryTunnelPeer requires the per-account inbound listener, a roster match and a positive Management decision.
func (mw *Middleware) tryTunnelPeer(w http.ResponseWriter, r *http.Request, host string, config DomainConfig, next http.Handler) (bool, int) {
	if !config.Private || mw.sessionValidator == nil && mw.resource == nil {
		return false, http.StatusNotFound
	}
	clientIP := mw.resolveClientIP(r)
	if !clientIP.IsValid() {
		return false, http.StatusNotFound
	}

	// Anti-spoof: only honour the tunnel-peer fast-path on requests that
	// were stamped by an overlay listener. Without that marker an
	// attacker could send a request from a colliding RFC1918 / CGNAT
	// source on the public listener and bypass operator auth.
	lookup := TunnelLookupFromContext(r.Context())
	if lookup == nil {
		return false, http.StatusNotFound
	}
	if !isTunnelSourceIP(clientIP) {
		return false, http.StatusNotFound
	}
	local, ok := lookup(clientIP)
	if !ok {
		mw.logger.WithFields(log.Fields{
			"host":   host,
			"remote": clientIP,
		}).Debug("local peerstore: tunnel IP not in account roster; denying without RPC")
		return false, http.StatusNotFound
	}

	if mw.resource != nil {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || remote.Addr().Unmap() != clientIP || local.PubKey == "" || local.TunnelIP != clientIP || config.AccountID == "" || config.ServiceID == "" {
			return false, http.StatusNotFound
		}
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetOrigin(proxy.OriginAuth)
			cd.SetAuthMethod(auth.MethodTunnel.String())
			cd.SetSuppressAccessLog(true)
		}
		return mw.resource.Serve(w, r, string(config.AccountID), string(config.ServiceID), clientIP, local.PubKey, func() bool {
			peer, ok := lookup(clientIP)
			return ok && peer.PubKey == local.PubKey && peer.TunnelIP == clientIP
		})
	}

	// No positive decision may outlive the request that obtained it. A policy
	// withdrawal must also take effect on the next request over a reused connection.
	ctx, cancel := context.WithTimeout(r.Context(), tunnelValidationTimeout)
	resp, err := mw.sessionValidator.ValidateTunnelPeer(ctx, &proto.ValidateTunnelPeerRequest{
		Domain:   host,
		TunnelIp: clientIP.String(),
	})
	if err == nil {
		err = ctx.Err()
	}
	cancel()
	if err != nil || resp == nil {
		mw.logger.WithError(err).Debug("ValidateTunnelPeer failed")
		return false, http.StatusServiceUnavailable
	}
	if !resp.GetValid() {
		return false, privateDenyStatus(r, resp)
	}

	// Private requests require fresh evidence of the tunnel source, never a browser cookie.
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetUserID(resp.GetUserId())
		cd.SetUserEmail(resp.GetUserEmail())
		cd.SetUserGroups(resp.GetPeerGroupIds())
		cd.SetUserGroupNames(resp.GetPeerGroupNames())
		cd.SetAuthMethod(auth.MethodTunnel.String())
	}
	next.ServeHTTP(w, r)
	return true, 0
}

// cgnatPrefix covers RFC 6598 100.64.0.0/10, the CGNAT block NetBird
// allocates tunnel addresses from by default. IsPrivate() doesn't include
// it, so we check it explicitly.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// isTunnelSourceIP reports whether ip falls within an address range typical
// of NetBird tunnels: RFC1918 private space, IPv6 ULA, or CGNAT 100.64/10
// (NetBird's default range). Loopback and link-local are excluded — the
// fast-path is meant for peer-to-peer mesh traffic, not localhost.
func isTunnelSourceIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	return cgnatPrefix.Contains(ip)
}

// forwardWithHeaderAuth checks for a Header auth scheme. If the header validates,
// the request is forwarded directly (no redirect), which is important for API clients.
func (mw *Middleware) forwardWithHeaderAuth(w http.ResponseWriter, r *http.Request, config DomainConfig, next http.Handler) bool {
	var presented []string
	for _, scheme := range config.Schemes {
		hdr, ok := scheme.(Header)
		if !ok {
			continue
		}

		present, matched, unusable := hdr.Verify(r)
		if matched {
			if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
				cd.SetUserID(auth.HeaderUserID)
				cd.SetAuthMethod(auth.MethodHeader.String())
			}
			next.ServeHTTP(w, r)
			return true
		}
		if unusable != nil {
			mw.logger.WithFields(log.Fields{
				"host":   r.Host,
				"header": hdr.headerName,
			}).WithError(unusable).Error("header auth: a configured hash cannot be decoded, so this header can never authenticate; re-save the service")
		}
		if present {
			presented = append(presented, hdr.headerName)
		}
	}

	if len(presented) == 0 {
		return false
	}

	mw.logger.WithFields(log.Fields{
		"host":    r.Host,
		"headers": presented,
	}).Debug("header auth rejected: no presented header matched a configured hash")
	setHeaderCapturedData(r.Context(), "", "", nil, nil)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return true
}

func setHeaderCapturedData(ctx context.Context, userID, userEmail string, groups, groupNames []string) {
	cd := proxy.CapturedDataFromContext(ctx)
	if cd == nil {
		return
	}
	cd.SetOrigin(proxy.OriginAuth)
	cd.SetAuthMethod(auth.MethodHeader.String())
	cd.SetUserID(userID)
	cd.SetUserEmail(userEmail)
	cd.SetUserGroups(groups)
	cd.SetUserGroupNames(groupNames)
}

// authenticateWithSchemes tries each configured auth scheme in order.
// On success it sets a session cookie and redirects; on failure it renders the login page.
func (mw *Middleware) authenticateWithSchemes(w http.ResponseWriter, r *http.Request, host string, config DomainConfig) {
	methods := make(map[string]string)
	var attemptedMethod string

	for _, scheme := range config.Schemes {
		token, promptData, err := mw.authenticateScheme(r, config, scheme)
		if err != nil {
			mw.writeAuthenticationError(w, r, scheme.Type(), err)
			return
		}

		// Track if credentials were submitted but auth failed
		if token == "" && wasCredentialSubmitted(r, scheme.Type()) {
			attemptedMethod = scheme.Type().String()
		}

		if token != "" {
			mw.handleAuthenticatedToken(w, r, host, token, config, scheme)
			return
		}
		methods[scheme.Type().String()] = promptData
	}

	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		if attemptedMethod != "" {
			cd.SetAuthMethod(attemptedMethod)
		}
	}

	web.ServeHTTP(w, r, map[string]any{"methods": methods}, http.StatusUnauthorized)
}

// handleAuthenticatedToken validates the token, handles denied access, and on
// success sets a session cookie and redirects to the original URL.
func (mw *Middleware) handleAuthenticatedToken(w http.ResponseWriter, r *http.Request, host, token string, config DomainConfig, scheme Scheme) {
	result, err := validateSessionToken(host, token, config.SessionPublicKey, scheme.Type())
	if err != nil {
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetOrigin(proxy.OriginAuth)
			cd.SetAuthMethod(scheme.Type().String())
		}
		status := http.StatusBadRequest
		msg := "invalid session token"
		if errors.Is(err, errValidationUnavailable) {
			status = http.StatusBadGateway
			msg = "authentication service unavailable"
		}
		http.Error(w, msg, status)
		return
	}

	if !result.Valid {
		var requestID string
		if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
			cd.SetOrigin(proxy.OriginAuth)
			cd.SetUserID(result.UserID)
			cd.SetUserEmail(result.UserEmail)
			cd.SetUserGroups(result.Groups)
			cd.SetUserGroupNames(result.GroupNames)
			cd.SetAuthMethod(scheme.Type().String())
			requestID = cd.GetRequestID()
		}
		web.ServeAccessDeniedPage(w, r, http.StatusForbidden, "Access Denied", "You are not authorized to access this service", requestID)
		return
	}

	setSessionCookie(w, token, config.SessionExpiration)

	// Redirect instead of forwarding the auth POST to the backend.
	// The browser will follow with a GET carrying the new session cookie.
	if cd := proxy.CapturedDataFromContext(r.Context()); cd != nil {
		cd.SetOrigin(proxy.OriginAuth)
		cd.SetUserID(result.UserID)
		cd.SetUserEmail(result.UserEmail)
		cd.SetUserGroups(result.Groups)
		cd.SetUserGroupNames(result.GroupNames)
		cd.SetAuthMethod(scheme.Type().String())
	}
	redirectURL := stripSessionTokenParam(r.URL)
	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
}

// setSessionCookie writes a session cookie with secure defaults.
func setSessionCookie(w http.ResponseWriter, token string, expiration time.Duration) {
	if expiration == 0 {
		expiration = auth.DefaultSessionExpiry
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(expiration.Seconds()),
	})
}

// wasCredentialSubmitted checks if credentials were submitted for the given auth method.
func wasCredentialSubmitted(r *http.Request, method auth.Method) bool {
	switch method {
	case auth.MethodPIN:
		return credentialFormValue(r, pinFormId) != ""
	case auth.MethodPassword:
		return credentialFormValue(r, passwordFormId) != ""

	}
	return false
}

// NewDomainConfig validates and builds an immutable domain configuration.
func NewDomainConfig(domain string, schemes []Scheme, publicKeyB64 string, expiration time.Duration, accountID types.AccountID, serviceID types.ServiceID, ipRestrictions *restrict.Filter, private bool, allowedGroups []string, opts ...DomainOption) (DomainConfig, error) {
	config := DomainConfig{
		Schemes:           append([]Scheme(nil), schemes...),
		SessionExpiration: expiration,
		AccountID:         accountID,
		ServiceID:         serviceID,
		IPRestrictions:    ipRestrictions,
		Private:           private,
		AllowedGroups:     groupSet(allowedGroups),
	}
	if len(schemes) > 0 {
		pubKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
		if err != nil {
			return DomainConfig{}, fmt.Errorf("decode session public key for domain %s: %w", domain, err)
		}
		if len(pubKeyBytes) != ed25519.PublicKeySize {
			return DomainConfig{}, fmt.Errorf("invalid session public key size for domain %s: got %d, want %d", domain, len(pubKeyBytes), ed25519.PublicKeySize)
		}
		config.SessionPublicKey = append(ed25519.PublicKey(nil), pubKeyBytes...)
	}
	for _, option := range opts {
		if option == nil {
			return DomainConfig{}, fmt.Errorf("nil domain option for domain %s", domain)
		}
		if err := option(&config); err != nil {
			return DomainConfig{}, fmt.Errorf("configure domain %s: %w", domain, err)
		}
	}
	if hasOIDCScheme(config.Schemes) {
		return DomainConfig{}, errors.New("interactive proxy authentication is disabled")
	}
	if config.Private && config.TargetResolver != nil && config.TargetResolver.HasBypass() {
		return DomainConfig{}, fmt.Errorf("authentication bypass is not allowed for private domain %s", domain)
	}
	return config, nil
}

// AddDomainConfig atomically publishes a validated domain configuration.
func (mw *Middleware) AddDomainConfig(domain string, config DomainConfig) {
	config.Schemes = append([]Scheme(nil), config.Schemes...)
	config.SessionPublicKey = append(ed25519.PublicKey(nil), config.SessionPublicKey...)
	config.AllowedGroups = cloneGroupSet(config.AllowedGroups)
	mw.domainsMux.Lock()
	defer mw.domainsMux.Unlock()
	mw.domains[domain] = config
}

// AddDomain registers authentication schemes for the given domain. With schemes a valid session public key is required.
// Private routes require a fresh tunnel decision regardless of the configured schemes.
// Management verifies group policy when authorizing private tunnel peers.
func (mw *Middleware) AddDomain(domain string, schemes []Scheme, publicKeyB64 string, expiration time.Duration, accountID types.AccountID, serviceID types.ServiceID, ipRestrictions *restrict.Filter, private bool, allowedGroups []string, opts ...DomainOption) error {
	config, err := NewDomainConfig(domain, schemes, publicKeyB64, expiration, accountID, serviceID, ipRestrictions, private, allowedGroups, opts...)
	if err != nil {
		return err
	}
	mw.AddDomainConfig(domain, config)
	return nil
}

func cloneGroupSet(groups map[string]struct{}) map[string]struct{} {
	if groups == nil {
		return nil
	}
	cloned := make(map[string]struct{}, len(groups))
	for group := range groups {
		cloned[group] = struct{}{}
	}
	return cloned
}

// RemoveDomain unregisters authentication for the given domain.
func (mw *Middleware) RemoveDomain(domain string) {
	mw.domainsMux.Lock()
	defer mw.domainsMux.Unlock()
	delete(mw.domains, domain)
}

// validateSessionToken accepts only the configured local service credential method.
func validateSessionToken(host, token string, publicKey ed25519.PublicKey, method auth.Method) (*validationResult, error) {
	userID, email, signedMethod, groups, groupNames, err := auth.ValidateSessionJWT(token, host, publicKey)
	if err == nil && (signedMethod != method.String() || (method != auth.MethodPIN && method != auth.MethodPassword)) {
		return nil, errors.New("unsupported or mismatched session method")
	}
	if err != nil {
		return nil, err
	}
	return &validationResult{UserID: userID, UserEmail: email, Valid: true, Groups: groups, GroupNames: groupNames}, nil
}

// groupSet builds the lookup set the cookie path consults, returning nil for an
// empty list so callers can test membership restriction with len().
func groupSet(groups []string) map[string]struct{} {
	if len(groups) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if g != "" {
			set[g] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// stripSessionTokenParam returns the request URI with the session hand-off
// query parameters removed so they don't linger in the browser's address bar
// or history.
func stripSessionTokenParam(u *url.URL) string {
	q := u.Query()
	if !q.Has(auth.SessionTokenQueryParam) && !q.Has(auth.SessionCodeQueryParam) {
		return u.RequestURI()
	}
	q.Del(auth.SessionTokenQueryParam)
	q.Del(auth.SessionCodeQueryParam)
	clean := *u
	clean.RawQuery = q.Encode()
	return clean.RequestURI()
}
