package siwc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const callbackPath = "/auth/callback"

// Login authorizes or reconnects a ChatGPT registration through a local browser
// and stores the resulting grant for protected transfer. A target host ID
// directs authorization to a self-hosted runtime without changing local state.
func Login(ctx context.Context, statePath, hostID string, out io.Writer) error {
	return NewStore(statePath).login(ctx, hostID, out)
}

func (s *Store) login(ctx context.Context, hostID string, out io.Writer) error {
	if hostID != "" && !validHostID(hostID) {
		return errors.New("ChatGPT host ID must be a UUIDv4 URN")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var current state
	if err := s.withLock(ctx, func() error {
		var err error
		current, err = s.prepareHost("")
		return err
	}); err != nil {
		return err
	}

	verifier, nonce, correlation := randomValue(), randomValue(), randomValue()
	challenge := sha256.Sum256([]byte(verifier))
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen for the local ChatGPT callback: %w", err)
	}
	defer listener.Close()
	address := listener.Addr().String()
	redirectURI := "http://" + address + callbackPath
	clientID := dynamicClientID
	if current.Registration != nil {
		clientID = current.Registration.ClientID
	}
	if hostID == "" {
		hostID = current.HostID
	}
	params := url.Values{
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"ext_agent_host_id":     {hostID},
		"scope":                 {scopes},
		"resource":              {resource},
		"state":                 {correlation},
		"nonce":                 {nonce},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
	if clientID == dynamicClientID {
		params.Set("agent_name_hint", appName)
	}
	// The displayed URL includes only this attempt's parameters. Reauthorization
	// binds the new grant by verified subject without printing an ID token hint.
	authorizeURL := s.oauth.authorizeURL + "?" + params.Encode()
	callback, err := awaitCode(ctx, listener, clientID, correlation, authorizeURL, out)
	if err != nil {
		return err
	}
	tokens, err := s.oauth.exchange(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {callback.clientID},
		"code":          {callback.code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirectURI},
		"resource":      {resource},
	})
	if err != nil {
		return err
	}
	received := s.now()
	verified, err := s.oauth.verifyIdentity(ctx, callback.clientID, nonce, tokens, s.now)
	if err != nil {
		return err
	}
	if current.Registration != nil && current.Registration.Subject != verified.Subject {
		return errors.New("ChatGPT signed in as a different account")
	}
	credentials, err := tokens.toGrant(received, nil)
	if err != nil {
		return err
	}
	next := &registration{ClientID: callback.clientID, Subject: verified.Subject, AuthorizedAt: verified.IssuedAt.UTC(), Grant: credentials}
	return s.withLock(ctx, func() error {
		current, err := s.prepareHost("")
		if err != nil {
			return err
		}
		return s.saveRegistration(current, next)
	})
}

type callbackResult struct {
	clientID string
	code     string
	err      error
}

func awaitCode(ctx context.Context, listener net.Listener, clientID, correlation, authorizeURL string, out io.Writer) (callbackResult, error) {
	result := make(chan callbackResult, 1)
	var finish sync.Once
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if r.Method != http.MethodGet || r.Host != listener.Addr().String() || r.URL.Path != callbackPath {
				http.NotFound(w, r)
				return
			}
			query, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(correlation)) != 1 {
				http.Error(w, "Invalid ChatGPT callback", http.StatusBadRequest)
				return
			}
			callback := validateCode(clientID, query)
			finish.Do(func() { result <- callback })
			if callback.err != nil {
				http.Error(w, "ChatGPT sign-in did not complete. Return to the terminal.", http.StatusBadRequest)
				return
			}
			fmt.Fprintln(w, "ChatGPT authorization received. Return to the terminal to finish sign-in.")
		}),
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	}()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	if _, err := fmt.Fprintf(out, "Continue with ChatGPT in your browser\n%s\n", authorizeURL); err != nil {
		return callbackResult{}, fmt.Errorf("display ChatGPT sign-in URL: %w", err)
	}
	select {
	case callback := <-result:
		return callback, callback.err
	case err := <-serveErr:
		return callbackResult{}, fmt.Errorf("receive ChatGPT callback: %w", err)
	case <-ctx.Done():
		return callbackResult{}, ctx.Err()
	}
}

func validateCode(clientID string, query url.Values) callbackResult {
	if query.Has("error") {
		return callbackResult{err: errors.New("ChatGPT authorization was denied or failed")}
	}
	issuedID := query.Get("client_id")
	if len(query["client_id"]) > 1 || (clientID != dynamicClientID && query.Has("client_id") && issuedID != clientID) {
		return callbackResult{err: errors.New("ChatGPT callback did not match the registered OAuth client")}
	}
	if clientID != dynamicClientID {
		issuedID = clientID
	}
	code := query.Get("code")
	if len(query["code"]) != 1 || !validOpaqueToken(code) || !validClientID(issuedID) {
		return callbackResult{err: errors.New("ChatGPT callback did not supply a valid OAuth client ID and authorization code")}
	}
	return callbackResult{clientID: issuedID, code: code}
}

func randomValue() string {
	var value [32]byte
	rand.Read(value[:])
	return base64.RawURLEncoding.EncodeToString(value[:])
}
