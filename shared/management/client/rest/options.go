package rest

import "net/http"

// option modifier for creation of Client
type option func(*Client)

// HTTPClient interface for HTTP client
type HttpClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// WithHTTPClient overrides HTTPClient used
func WithHttpClient(client HttpClient) option {
	return func(c *Client) {
		c.httpClient = client
	}
}

// WithBearerToken uses the externally issued dashboard JWT for authentication
func WithBearerToken(token string) option {
	return withAuthHeader("Bearer " + token)
}

// WithManagementURL overrides target NetBranch Management server
func WithManagementURL(url string) option {
	return func(c *Client) {
		c.managementURL = url
	}
}

func withAuthHeader(value string) option {
	return func(c *Client) {
		c.authHeader = value
	}
}

// WithUserAgent sets a custom User-Agent header for HTTP requests
func WithUserAgent(userAgent string) option {
	return func(c *Client) {
		c.userAgent = userAgent
	}
}
