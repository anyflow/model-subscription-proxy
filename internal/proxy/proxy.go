package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

const (
	responsesURL = "https://api.openai.com/v1/responses"
	maxBodyBytes = 32 << 20
)

type proxy struct {
	client        *http.Client
	responsesURL  string
	embeddingsURL string
	accessToken   func(context.Context) (string, error)
	rejectToken   func(context.Context, string) error
}

// New serves the two model operations using an OAuth access token supplied by
// the sign-in store and the full URL of a local OpenAI-compatible embeddings endpoint.
// The optional reject callback invalidates only the token used for a rejected request.
func New(accessToken func(context.Context) (string, error), embeddingsURL string, rejectToken ...func(context.Context, string) error) (http.Handler, error) {
	if accessToken == nil || len(rejectToken) > 1 {
		return nil, errors.New("a token source and at most one rejection callback are required")
	}
	endpoint, err := url.Parse(embeddingsURL)
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" ||
		endpoint.Fragment != "" || endpoint.Path != "/v1/embeddings" {
		return nil, errors.New("embeddings URL must be an absolute HTTP(S) URL ending in /v1/embeddings")
	}
	p := &proxy{
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		responsesURL:  responsesURL,
		embeddingsURL: endpoint.String(),
		accessToken:   accessToken,
	}
	if len(rejectToken) == 1 {
		p.rejectToken = rejectToken[0]
	}
	return p.handler(), nil
}

func (p *proxy) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/responses", p.responses)
	mux.HandleFunc("POST /v1/embeddings", p.embeddings)
	return mux
}

func (p *proxy) responses(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	request, stream, err := normalizeResponses(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	ctx := r.Context()
	response, token, ok := p.requestResponses(ctx, w, request)
	if !ok {
		return
	}
	if response.StatusCode == http.StatusUnauthorized && p.rejectToken != nil {
		response.Body.Close()
		if err := p.rejectToken(ctx, token); err != nil {
			writeError(w, http.StatusServiceUnavailable, "authentication_error", "ChatGPT authorization could not be renewed")
			return
		}
		response, _, ok = p.requestResponses(ctx, w, request)
		if !ok {
			return
		}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		writeUpstreamError(w, response)
		return
	}
	// Some ChatGPT plan responses omit Content-Type. Validate their SSE frames
	// with the same parser used for explicitly typed streams.
	if response.Header.Get("Content-Type") != "" && contentType(response) != "text/event-stream" {
		writeError(w, http.StatusBadGateway, "upstream_error", "ChatGPT did not return a Responses event stream")
		return
	}
	serveEvents(w, response.Body, stream)
}

func (p *proxy) requestResponses(ctx context.Context, w http.ResponseWriter, body []byte) (*http.Response, string, bool) {
	token, err := p.accessToken(ctx)
	if err != nil || token == "" || strings.HasPrefix(token, "sk-") || strings.ContainsAny(token, " \t\r\n") {
		writeError(w, http.StatusServiceUnavailable, "authentication_error", "ChatGPT subscription authorization is unavailable")
		return nil, "", false
	}
	response, err := p.post(ctx, p.responsesURL, "text/event-stream", token, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_error", "ChatGPT request failed")
		return nil, "", false
	}
	return response, token, true
}

func (p *proxy) embeddings(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	response, err := p.post(r.Context(), p.embeddingsURL, "application/json", "", body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_error", "local embeddings request failed")
		return
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		writeError(w, http.StatusBadGateway, "upstream_error", "local embeddings returned a redirect")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

func (p *proxy) post(ctx context.Context, endpoint, accept, token string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", accept)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return p.client.Do(request)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body exceeds 32 MiB")
		return nil, false
	}
	body = bytes.TrimSpace(body)
	if err != nil || len(body) == 0 || body[0] != '{' || !json.Valid(body) {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "request body must be a JSON object")
		return nil, false
	}
	return body, true
}

func contentType(response *http.Response) string {
	value, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	return value
}

func writeUpstreamError(w http.ResponseWriter, response *http.Response) {
	status := response.StatusCode
	if status < 400 {
		status = http.StatusBadGateway
	}
	if retryAfter := response.Header.Get("Retry-After"); retryAfter != "" {
		w.Header().Set("Retry-After", retryAfter)
	}
	// The upstream error text can contain account details or a credential.
	writeError(w, status, "upstream_error", fmt.Sprintf("ChatGPT rejected the request (%d %s)", status, http.StatusText(status)))
}

func writeError(w http.ResponseWriter, status int, kind, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"type": kind, "message": message}})
}
