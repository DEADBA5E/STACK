package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/DEADBA5E/stack/gateway/oidc"
	"github.com/DEADBA5E/stack/gateway/secrets"
	"github.com/cockroachdb/errors"
	"github.com/danielgtaylor/huma/v2"
)

type Discovery struct {
	GrantTypesSupported               []string `json:"grant_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	Issuer                            string   `json:"issuer"`
	JWKSURI                           string   `json:"jwks_uri"`
	ScopesSupported                   []string `json:"scopes_supported"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

type TokenIn struct {
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	GrantType    string `enum:"client_credentials" json:"grant_type"`
	Scope        string `doc:"space separated scopes; defaults to all of the client's" json:"scope,omitempty"`
}

type Token struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	TokenType   string `json:"token_type"`
}

type discoveryResponse struct {
	Body Discovery
}

type jwksResponse struct {
	Body oidc.JWKS
}

type tokenRequest struct {
	Authorization string  `doc:"client_secret_basic credentials" header:"Authorization"`
	Body          TokenIn `contentType:"application/x-www-form-urlencoded"`
}

type tokenResponse struct {
	Body         Token
	CacheControl string `header:"Cache-Control"`
}

func registerOIDC(api huma.API, h handlers) {
	huma.Register(api, huma.Operation{Method: http.MethodGet, OperationID: "get-openid-configuration", Path: "/.well-known/openid-configuration", Summary: "Get the OpenID provider configuration", Tags: []string{"oidc"}}, h.discovery)
	huma.Register(api, huma.Operation{Method: http.MethodGet, OperationID: "get-jwks", Path: "/jwks.json", Summary: "Get the token signing keys", Tags: []string{"oidc"}}, h.jwks)
	huma.Register(api, huma.Operation{Method: http.MethodPost, OperationID: "create-token", Path: "/oauth/token", Summary: "Issue an access token with the client credentials grant", Tags: []string{"oidc"}}, h.token)
}

func (h handlers) discovery(ctx context.Context, _ *struct{}) (*discoveryResponse, error) {
	return &discoveryResponse{Body: Discovery{
		GrantTypesSupported:               []string{"client_credentials"},
		IDTokenSigningAlgValuesSupported:  []string{"ES256"},
		Issuer:                            h.issuer.URL,
		JWKSURI:                           h.issuer.URL + "/jwks.json",
		ScopesSupported:                   secrets.Scopes,
		TokenEndpoint:                     h.issuer.URL + "/oauth/token",
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post"},
	}}, nil
}

func (h handlers) jwks(ctx context.Context, _ *struct{}) (*jwksResponse, error) {
	keys, err := h.issuer.JWKS()
	if err != nil {
		return nil, err
	}
	return &jwksResponse{Body: keys}, nil
}

func (h handlers) token(ctx context.Context, in *tokenRequest) (*tokenResponse, error) {
	id, secret, err := clientCredentials(in)
	if err != nil {
		return nil, huma.Error401Unauthorized("invalid_client")
	}
	client, err := h.secrets.Authenticate(ctx, id, secret)
	switch {
	case errors.Is(err, secrets.ErrUnauthorized):
		return nil, huma.Error401Unauthorized("invalid_client")
	case err != nil:
		return nil, err
	}
	scopes := client.Scopes
	if in.Body.Scope != "" {
		scopes = strings.Fields(in.Body.Scope)
		for _, scope := range scopes {
			if !slices.Contains(client.Scopes, scope) {
				return nil, huma.Error400BadRequest("invalid_scope")
			}
		}
	}
	token, err := h.issuer.Issue(client.ID, scopes)
	if err != nil {
		return nil, err
	}
	return &tokenResponse{
		Body:         Token{AccessToken: token, ExpiresIn: int(oidc.TokenTTL.Seconds()), Scope: strings.Join(scopes, " "), TokenType: "Bearer"},
		CacheControl: "no-store",
	}, nil
}

func clientCredentials(in *tokenRequest) (string, string, error) {
	encoded, ok := strings.CutPrefix(in.Authorization, "Basic ")
	if !ok {
		if in.Body.ClientID == "" {
			return "", "", errors.New("api: client credentials required")
		}
		return in.Body.ClientID, in.Body.ClientSecret, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", errors.Wrap(err, "api: basic credentials")
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", errors.New("api: basic credentials")
	}
	id, err := url.QueryUnescape(user)
	if err != nil {
		return "", "", errors.Wrap(err, "api: client id")
	}
	secret, err := url.QueryUnescape(pass)
	return id, secret, errors.Wrap(err, "api: client secret")
}
