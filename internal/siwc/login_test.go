package siwc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type shownURL chan string

func (out shownURL) Write(text []byte) (int, error) {
	_, address, _ := strings.Cut(string(text), "\n")
	out <- strings.TrimSpace(address)
	return len(text), nil
}

func TestLoginUsesIssuedClientPKCEAndVerifiedIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const clientID = "oaiapp_fixture"
	oauth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kid": "test-key", "kty": "RSA", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error("could not parse token request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := strings.SplitN(r.Form.Get("code"), ".", 3)
		challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if len(code) != 3 || r.Method != http.MethodPost || r.Form.Get("grant_type") != "authorization_code" ||
			r.Form.Get("client_id") != clientID || r.Form.Get("resource") != resource || r.Form.Get("redirect_uri") != code[2] ||
			base64.RawURLEncoding.EncodeToString(challenge[:]) != code[1] || len(r.Form.Get("code_verifier")) < 43 {
			t.Error("incorrect authorization code exchange")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		accessToken := "fixture.access"
		hash := sha256.Sum256([]byte(accessToken))
		idToken := signIDToken(t, key, map[string]any{
			"iss": "http://" + r.Host, "sub": "fixture-owner", "aud": clientID, "nonce": code[0],
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "at_hash": base64.RawURLEncoding.EncodeToString(hash[:16]),
		})
		json.NewEncoder(w).Encode(map[string]any{
			"id_token": idToken, "access_token": accessToken, "refresh_token": "fixture.refresh", "token_type": "Bearer",
			"expires_in": 3600, "scope": scopes, "earliest_refresh_at": now.Add(45 * time.Minute).Unix(),
		})
	}))
	defer oauth.Close()
	providerURL := oauth.URL
	s := NewStore(filepath.Join(t.TempDir(), "chatgpt.json"))
	s.oauth.issuerURL, s.oauth.authorizeURL, s.oauth.tokenURL, s.oauth.jwksURL = providerURL, providerURL+"/authorize", providerURL+"/token", providerURL+"/keys"

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	callback := func(expectedClient, targetHost string, wrongNonce bool) error {
		out, done := make(shownURL, 1), make(chan error, 1)
		go func() { done <- s.login(ctx, targetHost, out) }()
		var authorizeURL string
		select {
		case authorizeURL = <-out:
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
		authorize, err := url.Parse(authorizeURL)
		if err != nil {
			return err
		}
		params := authorize.Query()
		expectedHost := targetHost
		if expectedHost == "" {
			expectedHost, err = HostID(ctx, s.path)
			if err != nil {
				return err
			}
		}
		if authorize.Path != "/authorize" || params.Get("client_id") != expectedClient || params.Get("code_challenge_method") != "S256" ||
			params.Get("scope") != scopes || params.Get("resource") != resource || params.Get("response_type") != "code" ||
			!validHostID(expectedHost) || params.Get("ext_agent_host_id") != expectedHost || params.Has("id_token_hint") || (expectedClient == dynamicClientID && params.Get("agent_name_hint") != "home-platform") ||
			(expectedClient != dynamicClientID && params.Has("agent_name_hint")) {
			return errors.New("incorrect authorization parameters")
		}
		redirect, err := url.Parse(params.Get("redirect_uri"))
		if err != nil || redirect.Hostname() != "127.0.0.1" || redirect.Path != callbackPath {
			return errors.New("redirect was not a numeric loopback callback")
		}
		makeRequest := func(q url.Values, wantStatus int) error {
			redirect.RawQuery = q.Encode()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, redirect.String(), nil)
			if err != nil {
				return err
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				return err
			}
			response.Body.Close()
			if response.StatusCode != wantStatus {
				return errors.New("callback returned unexpected HTTP status")
			}
			return nil
		}
		if err := makeRequest(url.Values{"state": {"invalid"}, "code": {"invalid"}}, http.StatusBadRequest); err != nil {
			return err
		}
		nonce := params.Get("nonce")
		if wrongNonce {
			nonce = "invalid"
		}
		code := strings.Join([]string{nonce, params.Get("code_challenge"), params.Get("redirect_uri")}, ".")
		query := url.Values{"state": {params.Get("state")}, "code": {code}}
		if expectedClient == dynamicClientID {
			query.Set("client_id", clientID)
		}
		if err := makeRequest(query, http.StatusOK); err != nil {
			return err
		}
		return <-done
	}
	if err := callback(dynamicClientID, "", false); err != nil {
		t.Fatal(err)
	}
	saved, err := readState(s.path)
	if err != nil || saved.Registration.Subject != "fixture-owner" || saved.Registration.ClientID != clientID || !saved.Registration.Grant.EarliestRefresh.Equal(now.Add(45*time.Minute).Truncate(time.Second)) {
		t.Fatalf("verified registration was not saved, read error %v", err)
	}
	proxyState := filepath.Join(t.TempDir(), "chatgpt.json")
	proxyHost, err := HostID(ctx, proxyState)
	if err != nil || !validHostID(proxyHost) || proxyHost == saved.HostID {
		t.Fatalf("could not initialize a distinct proxy host ID: %v", err)
	}
	if err := callback(clientID, proxyHost, true); err == nil || !strings.Contains(err.Error(), "verify the ChatGPT ID token") {
		t.Fatalf("relogin with wrong nonce returned %v", err)
	}
	latest, err := readState(s.path)
	if err != nil || latest.HostID != saved.HostID || !latest.Registration.Grant.SavedAt.Equal(saved.Registration.Grant.SavedAt) {
		t.Fatalf("rejected callback changed the saved grant, read error %v", err)
	}
	if err := callback(clientID, proxyHost, false); err != nil {
		t.Fatal(err)
	}
	local, err := readState(s.path)
	if err != nil || local.HostID != saved.HostID {
		t.Fatalf("targeted authorization changed the local host ID: %v", err)
	}
	file, err := os.Open(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := Import(ctx, proxyState, "", file); err != nil {
		t.Fatal(err)
	}
	proxy, err := readState(proxyState)
	if err != nil || proxy.HostID != proxyHost || proxy.Registration.ClientID != clientID {
		t.Fatalf("proxy did not retain its host ID and import the issued registration: %v", err)
	}
}

func signIDToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Error(err)
		return ""
	}
	header := []byte(`{"alg":"RS256","kid":"test-key"}`)
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	hash := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Error(err)
		return ""
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}
