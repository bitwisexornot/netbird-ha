package rest

import (
	"context"
	"errors"

	"github.com/bitwisexornot/netbranch/shared/management/http/api"
)

// TokensAPI APIs for PATs, do not use directly
type TokensAPI struct {
	c *Client
}

// List list user tokens
// See more: https://docs.netbranch.io/api/resources/tokens#list-all-tokens
func (a *TokensAPI) List(ctx context.Context, userID string) ([]api.PersonalAccessToken, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/users/"+userID+"/tokens", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[[]api.PersonalAccessToken](resp)
	return ret, err
}

// Get get user token info
// See more: https://docs.netbranch.io/api/resources/tokens#retrieve-a-token
func (a *TokensAPI) Get(ctx context.Context, userID, tokenID string) (*api.PersonalAccessToken, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/users/"+userID+"/tokens/"+tokenID, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.PersonalAccessToken](resp)
	return &ret, err
}

// Delete delete user token
// See more: https://docs.netbranch.io/api/resources/tokens#delete-a-token
func (a *TokensAPI) Delete(ctx context.Context, userID, tokenID string) error {
	resp, err := a.c.NewRequest(ctx, "DELETE", "/api/users/"+userID+"/tokens/"+tokenID, nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	return nil
}

// Create fails locally. This fork never issues personal tokens.
func (*TokensAPI) Create(context.Context, string, api.PostApiUsersUserIdTokensJSONRequestBody) (*api.PersonalAccessToken, error) {
	return nil, errors.New("personal token issuance is disabled")
}
