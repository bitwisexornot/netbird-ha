package rest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/bitwisexornot/netbranch/shared/management/http/util"
)

// APIError represents an error response from the management API.
type APIError struct {
	StatusCode int
	Message    string
}

// Error implements the error interface.
func (e *APIError) Error() string {
	return e.Message
}

// IsNotFound returns true if the error represents a 404 Not Found response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	if ok := errors.As(err, &apiErr); ok {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return false
}

// Client Management service HTTP REST API Client
type Client struct {
	managementURL string
	authHeader    string
	httpClient    HttpClient
	userAgent     string

	// Accounts NetBranch account APIs
	// see more: https://docs.netbranch.io/api/resources/accounts
	Accounts *AccountsAPI

	// Users NetBranch users APIs
	// see more: https://docs.netbranch.io/api/resources/users
	Users *UsersAPI

	// Tokens NetBranch tokens APIs
	// see more: https://docs.netbranch.io/api/resources/tokens
	Tokens *TokensAPI

	// Peers NetBranch peers APIs
	// see more: https://docs.netbranch.io/api/resources/peers
	Peers *PeersAPI

	// SetupKeys NetBranch setup keys APIs
	// see more: https://docs.netbranch.io/api/resources/setup-keys
	SetupKeys *SetupKeysAPI

	// Groups NetBranch groups APIs
	// see more: https://docs.netbranch.io/api/resources/groups
	Groups *GroupsAPI

	// Policies NetBranch policies APIs
	// see more: https://docs.netbranch.io/api/resources/policies
	Policies *PoliciesAPI

	// PostureChecks NetBranch posture checks APIs
	// see more: https://docs.netbranch.io/api/resources/posture-checks
	PostureChecks *PostureChecksAPI

	// Networks NetBranch networks APIs
	// see more: https://docs.netbranch.io/api/resources/networks
	Networks *NetworksAPI

	// Routes NetBranch routes APIs
	// see more: https://docs.netbranch.io/api/resources/routes
	Routes *RoutesAPI

	// DNS NetBranch DNS APIs
	// see more: https://docs.netbranch.io/api/resources/dns
	DNS *DNSAPI

	// DNSZones NetBranch DNS Zones APIs
	// see more: https://docs.netbranch.io/api/resources/dns-zones
	DNSZones *DNSZonesAPI

	// GeoLocation NetBranch Geo Location APIs
	// see more: https://docs.netbranch.io/api/resources/geo-locations
	GeoLocation *GeoLocationAPI

	// Events NetBranch Events APIs
	// see more: https://docs.netbranch.io/api/resources/events
	Events *EventsAPI

	// Billing NetBranch Billing APIs for subscriptions, plans, and invoices
	// see more: https://docs.netbranch.io/api/resources/billing
	Billing *BillingAPI

	// MSP NetBranch MSP tenant management APIs
	// see more: https://docs.netbranch.io/api/resources/msp
	MSP *MSPAPI

	// EDR NetBranch EDR integration APIs (Intune, SentinelOne, Falcon, Huntress)
	// see more: https://docs.netbranch.io/api/resources/edr
	EDR *EDRAPI

	// SCIM NetBranch SCIM IDP integration APIs
	// see more: https://docs.netbranch.io/api/resources/scim
	SCIM *SCIMAPI

	// GoogleIDP NetBranch Google Workspace IDP integration APIs
	GoogleIDP *GoogleIDPAPI

	// AzureIDP NetBranch Azure AD IDP integration APIs
	AzureIDP *AzureIDPAPI

	// OktaScimIDP NetBranch Okta SCIM IDP integration APIs
	OktaScimIDP *OktaScimIDPAPI

	// EventStreaming NetBranch Event Streaming integration APIs
	// see more: https://docs.netbranch.io/api/resources/event-streaming
	EventStreaming *EventStreamingAPI

	// ReverseProxyServices NetBranch reverse proxy services APIs
	ReverseProxyServices *ReverseProxyServicesAPI

	// ReverseProxyClusters NetBranch reverse proxy clusters APIs
	ReverseProxyClusters *ReverseProxyClustersAPI

	// ReverseProxyDomains NetBranch reverse proxy domains APIs
	ReverseProxyDomains *ReverseProxyDomainsAPI

	// ReverseProxyTokens account-scoped proxy access tokens used to register
	// self-hosted (bring-your-own-proxy) `netbranch proxy` instances.
	ReverseProxyTokens *ReverseProxyTokensAPI

	// AgentNetwork NetBranch Agent Network (AI/LLM gateway) APIs: catalog,
	// providers, policies, guardrails, budget rules and account settings.
	AgentNetwork *AgentNetworkAPI
}

// NewWithBearerToken initialize new Client instance using Bearer token type
func NewWithBearerToken(managementURL, token string) *Client {
	return NewWithOptions(
		WithManagementURL(managementURL),
		WithBearerToken(token),
	)
}

// NewWithOptions initialize new Client instance with options
func NewWithOptions(opts ...option) *Client {
	client := &Client{
		httpClient: http.DefaultClient,
	}

	for _, option := range opts {
		option(client)
	}

	client.initialize()
	return client
}

func (c *Client) initialize() {
	c.Accounts = &AccountsAPI{c}
	c.Users = &UsersAPI{c}
	c.Tokens = &TokensAPI{c}
	c.Peers = &PeersAPI{c}
	c.SetupKeys = &SetupKeysAPI{c}
	c.Groups = &GroupsAPI{c}
	c.Policies = &PoliciesAPI{c}
	c.PostureChecks = &PostureChecksAPI{c}
	c.Networks = &NetworksAPI{c}
	c.Routes = &RoutesAPI{c}
	c.DNS = &DNSAPI{c}
	c.DNSZones = &DNSZonesAPI{c}
	c.GeoLocation = &GeoLocationAPI{c}
	c.Events = &EventsAPI{c}
	c.Billing = &BillingAPI{c}
	c.MSP = &MSPAPI{c}
	c.EDR = &EDRAPI{c}
	c.SCIM = &SCIMAPI{c}
	c.GoogleIDP = &GoogleIDPAPI{c}
	c.AzureIDP = &AzureIDPAPI{c}
	c.OktaScimIDP = &OktaScimIDPAPI{c}
	c.EventStreaming = &EventStreamingAPI{c}
	c.ReverseProxyServices = &ReverseProxyServicesAPI{c}
	c.ReverseProxyClusters = &ReverseProxyClustersAPI{c}
	c.ReverseProxyDomains = &ReverseProxyDomainsAPI{c}
	c.ReverseProxyTokens = &ReverseProxyTokensAPI{c}
	c.AgentNetwork = &AgentNetworkAPI{c}
}

// NewRequest creates and executes new management API request
func (c *Client) NewRequest(ctx context.Context, method, path string, body io.Reader, query map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.managementURL+path, body)
	if err != nil {
		return nil, err
	}

	req.Header.Add("Authorization", c.authHeader)
	req.Header.Add("Accept", "application/json")
	if body != nil {
		req.Header.Add("Content-Type", "application/json")
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}

	if len(query) != 0 {
		q := req.URL.Query()
		for k, v := range query {
			q.Add(k, v)
		}
		req.URL.RawQuery = q.Encode()
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode > 299 {
		parsedErr, pErr := parseResponse[util.ErrorResponse](resp)
		if pErr != nil {
			return nil, pErr
		}
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    parsedErr.Message,
		}
	}

	return resp, nil
}

func parseResponse[T any](resp *http.Response) (T, error) {
	var ret T
	if resp.Body == nil {
		return ret, fmt.Errorf("body missing, HTTP Error code %d", resp.StatusCode)
	}
	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		return ret, err
	}
	err = json.Unmarshal(bs, &ret)
	if err != nil {
		return ret, fmt.Errorf("error code %d, error unmarshalling body: %w", resp.StatusCode, err)
	}

	return ret, nil
}
