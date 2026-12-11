package siwc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	appName         = "model-subscription-proxy"
	issuer          = "https://auth.openai.com"
	resource        = "https://api.openai.com/v1"
	planScope       = "chatgpt.tokens.use.direct"
	scopes          = "openid profile email offline_access resource.invoke " + planScope
	dynamicClientID = "dynamic_agent_client"
)

var (
	clientIDPattern    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,200}$`)
	bearerTokenPattern = regexp.MustCompile(`^[a-zA-Z0-9._~+/\-]+=*$`)
)

type oauthClient struct {
	issuerURL    string
	authorizeURL string
	tokenURL     string
	jwksURL      string
	http         *http.Client
}

func openAIOAuth() oauthClient {
	return oauthClient{
		issuerURL: issuer, authorizeURL: issuer + "/api/accounts/authorize",
		tokenURL: issuer + "/api/accounts/oauth/token", jwksURL: issuer + "/.well-known/jwks.json",
		http: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type tokenResponse struct {
	IDToken         string          `json:"id_token"`
	AccessToken     string          `json:"access_token"`
	RefreshToken    string          `json:"refresh_token"`
	TokenType       string          `json:"token_type"`
	ExpiresIn       int64           `json:"expires_in"`
	EarliestRefresh json.RawMessage `json:"earliest_refresh_at"`
	Scope           *string         `json:"scope"`
}

func (c oauthClient) exchange(ctx context.Context, form url.Values) (tokenResponse, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, errors.New("could not prepare ChatGPT token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return tokenResponse{}, errors.New("ChatGPT token endpoint is unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxStateBytes+1))
	if err != nil || len(data) > maxStateBytes {
		return tokenResponse{}, errors.New("could not read ChatGPT token response")
	}
	if response.StatusCode != http.StatusOK {
		var failure struct{ Error string }
		if json.Unmarshal(data, &failure) == nil {
			switch failure.Error {
			case "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired", "refresh_token_invalidated", "refresh_token_reused":
				if form.Get("grant_type") == "refresh_token" {
					return tokenResponse{}, ErrLoginRequired
				}
				return tokenResponse{}, errors.New("ChatGPT did not accept the authorization code, start sign-in again")
			case "invalid_client":
				return tokenResponse{}, errors.New("ChatGPT did not accept the issued OAuth client ID")
			}
		}
		return tokenResponse{}, fmt.Errorf("ChatGPT token endpoint returned HTTP %d", response.StatusCode)
	}
	var tokens tokenResponse
	if err := json.Unmarshal(data, &tokens); err != nil {
		return tokenResponse{}, errors.New("invalid ChatGPT token response")
	}
	return tokens, nil
}

func (c oauthClient) refresh(ctx context.Context, entry *registration, now func() time.Time) (*grant, error) {
	tokens, err := c.exchange(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {entry.ClientID},
		"refresh_token": {entry.Grant.RefreshToken},
		"resource":      {resource},
	})
	if err != nil {
		return nil, err
	}
	// The existing ID token binds the registration. The trusted token endpoint
	// authenticates renewal with the issued client and the previous refresh token.
	tokens.IDToken = entry.Grant.IDToken
	next, err := tokens.toGrant(now(), entry.Grant.Scopes)
	if err != nil {
		return nil, fmt.Errorf("renew ChatGPT credentials: %w", ErrLoginRequired)
	}
	return next, nil
}

func (t tokenResponse) toGrant(received time.Time, previousScopes []string) (*grant, error) {
	granted := previousScopes
	if t.Scope != nil {
		granted = strings.Fields(*t.Scope)
	}
	if !slices.Contains(granted, planScope) {
		return nil, errors.New("ChatGPT did not grant permission to use the subscription")
	}
	if !strings.EqualFold(t.TokenType, "Bearer") || t.ExpiresIn <= 0 || t.ExpiresIn > int64((365*24*time.Hour)/time.Second) {
		return nil, errors.New("invalid ChatGPT token type or expiry")
	}
	result := &grant{
		AccessToken: t.AccessToken, RefreshToken: t.RefreshToken, IDToken: t.IDToken,
		Scopes: granted, SavedAt: received.UTC(), ExpiresAt: received.UTC().Add(time.Duration(t.ExpiresIn) * time.Second),
		EarliestRefresh: earliestRefresh(t.EarliestRefresh),
	}
	if !result.valid() {
		return nil, errors.New("ChatGPT did not return a complete usable grant")
	}
	return result, nil
}

func earliestRefresh(raw json.RawMessage) time.Time {
	if seconds, err := strconv.ParseInt(string(raw), 10, 64); err == nil && seconds > 0 {
		return time.Unix(seconds, 0).UTC()
	}
	var when time.Time
	_ = json.Unmarshal(raw, &when)
	return when.UTC()
}

func (g *grant) valid() bool {
	return bearerTokenPattern.MatchString(g.AccessToken) && validOpaqueToken(g.RefreshToken) && validOpaqueToken(g.IDToken) &&
		slices.Contains(g.Scopes, planScope) && !g.SavedAt.IsZero() && g.ExpiresAt.After(g.SavedAt)
}

func validClientID(clientID string) bool {
	return clientID != dynamicClientID && clientIDPattern.MatchString(clientID)
}

func validOpaqueToken(token string) bool {
	if token == "" {
		return false
	}
	for _, character := range token {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func (c oauthClient) verifyIdentity(ctx context.Context, clientID, nonce string, tokens tokenResponse, now func() time.Time) (*oidc.IDToken, error) {
	ctx = oidc.ClientContext(ctx, c.http)
	verifier := oidc.NewVerifier(c.issuerURL, oidc.NewRemoteKeySet(ctx, c.jwksURL), &oidc.Config{
		ClientID: clientID, SupportedSigningAlgs: []string{oidc.RS256}, Now: now,
	})
	verified, err := verifier.Verify(ctx, tokens.IDToken)
	if err != nil || verified.Subject == "" || verified.Nonce != nonce || verified.IssuedAt.IsZero() || verified.IssuedAt.After(now().Add(5*time.Second)) {
		return nil, errors.New("could not verify the ChatGPT ID token")
	}
	var claims struct {
		AuthorizedParty *string `json:"azp"`
	}
	if err := verified.Claims(&claims); err != nil || (claims.AuthorizedParty == nil && len(verified.Audience) > 1) || (claims.AuthorizedParty != nil && *claims.AuthorizedParty != clientID) {
		return nil, errors.New("ChatGPT ID token has an invalid authorized party")
	}
	if verified.AccessTokenHash != "" && verified.VerifyAccessToken(tokens.AccessToken) != nil {
		return nil, errors.New("ChatGPT access token does not match the ID token")
	}
	return verified, nil
}
