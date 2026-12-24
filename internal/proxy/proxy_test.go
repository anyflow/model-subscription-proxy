package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const toolEvent = "event: response.output_item.done\n" +
	`data: {"type":"response.output_item.done","item":{"type":"function_call","name":"lookup","namespace":"client_tools","call_id":"call_1","id":"fc_1","arguments":"{}"}}` + "\n\n"

const responseObject = `{"object":"response","id":"resp_1","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done","annotations":[]}]}],"usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}`

const terminalEvent = "event: response.completed\n" +
	`data: {"type":"response.completed","response":` + responseObject + "}\n\n"

func fixture(t *testing.T, upstream http.HandlerFunc) (*openAI, http.Handler) {
	t.Helper()
	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)
	p := &openAI{
		responsesURL: server.URL + "/v1/responses",
		accessToken:  func(context.Context) (string, error) { return "oauth-test-token", nil },
	}
	handler, err := New(p, server.URL+"/v1/embeddings")
	if err != nil {
		t.Fatal(err)
	}
	return p, handler
}

func invoke(handler http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller-credential")
	req.Header.Set("X-Untrusted-Header", "ignore me")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestResponsesUsesConfiguredHandler(t *testing.T) {
	provider := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler, err := New(provider, "http://localhost/v1/embeddings")
	if err != nil {
		t.Fatal(err)
	}
	if w := invoke(handler, "/v1/responses", "{}"); w.Code != http.StatusNoContent {
		t.Fatalf("configured handler returned %d", w.Code)
	}
}

func TestResponsesToolRoundTrip(t *testing.T) {
	_, handler := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer oauth-test-token" {
			t.Errorf("authorization = %q", got)
		}
		if r.Header.Get("X-Untrusted-Header") != "" {
			t.Error("the proxy forwarded an untrusted header")
		}
		var req struct {
			Store  *bool             `json:"store"`
			Stream bool              `json:"stream"`
			Input  []map[string]any  `json:"input"`
			Tools  []json.RawMessage `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			http.Error(w, "bad test request", http.StatusBadRequest)
			return
		}
		if req.Store == nil || *req.Store || !req.Stream {
			t.Errorf("missing SIWC flags: %#v", req)
		}
		if len(req.Tools) != 1 {
			t.Errorf("tools = %s", req.Tools)
		} else {
			want := `{"description":"Tools supplied by the caller.","name":"client_tools","tools":[{"name":"lookup","type":"function"},{"name":"search","type":"custom"}],"type":"namespace"}`
			if string(req.Tools[0]) != want {
				t.Errorf("namespace = %s", req.Tools[0])
			}
		}
		if len(req.Input) == 1 {
			if req.Input[0]["role"] != "developer" {
				t.Errorf("system message was not translated: %v", req.Input)
			}
		} else if len(req.Input) == 2 {
			if req.Input[0]["namespace"] != "client_tools" || req.Input[0]["call_id"] != "call_1" ||
				req.Input[1]["call_id"] != "call_1" || req.Input[1]["output"] != "found" {
				t.Errorf("invalid tool continuation: %v", req.Input)
			}
		} else {
			t.Errorf("history = %v", req.Input)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if len(req.Input) == 1 {
			_, _ = io.WriteString(w, toolEvent)
		}
		_, _ = io.WriteString(w, terminalEvent)
	})

	const tools = `,"tools":[{"type":"function","name":"lookup"},{"type":"custom","name":"search"}]}`
	first := invoke(handler, "/v1/responses", `{"model":"example","store":true,"stream":true,"input":[{"type":"message","role":"system","content":"Follow directions"}]`+tools)
	if first.Code != http.StatusOK || first.Header().Get("Content-Type") != "text/event-stream" || !first.Flushed ||
		first.Body.String() != toolEvent+terminalEvent {
		t.Fatalf("stream response = %d %s", first.Code, first.Body.String())
	}
	second := invoke(handler, "/v1/responses", `{"model":"example","input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"found"}]`+tools)
	if second.Code != http.StatusOK || second.Header().Get("Content-Type") != "application/json" ||
		second.Body.String() != responseObject {
		t.Fatalf("non-streaming response = %d %s", second.Code, second.Body.String())
	}
}

func TestResponsesMissingContentType(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		wantStatus              int
	}{
		{"valid events", "", terminalEvent, http.StatusOK},
		{"invalid body", "", "<html>error</html>\n\n", http.StatusBadGateway},
		{"malformed event", "", "data: invalid\n\n", http.StatusBadGateway},
		{"explicit wrong type", "application/json", terminalEvent, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, handler := fixture(t, func(w http.ResponseWriter, _ *http.Request) {
				// Suppress net/http's automatic Content-Type detection.
				w.Header()["Content-Type"] = nil
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				_, _ = io.WriteString(w, tc.body)
			})
			for _, stream := range []bool{false, true} {
				req := fmt.Sprintf(`{"model":"example","input":"hello","stream":%t}`, stream)
				w := invoke(handler, "/v1/responses", req)
				if w.Code != tc.wantStatus {
					t.Fatalf("stream=%t: got status %d, want %d", stream, w.Code, tc.wantStatus)
				}
				if tc.wantStatus == http.StatusOK {
					want := responseObject
					if stream {
						want = terminalEvent
					}
					if w.Body.String() != want {
						t.Fatalf("stream=%t: unexpected response %q", stream, w.Body.String())
					}
				}
			}
		})
	}
}

func TestResponsesRejectUnsupportedFieldsAndTools(t *testing.T) {
	_, handler := fixture(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("an unsupported request reached upstream")
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, field := range []string{
		`"temperature":0`, `"max_output_tokens":100`, `"previous_response_id":"resp_1"`,
		`"tools":[{"type":"mcp"}]`, `"stream":"true"`,
	} {
		t.Run(field, func(t *testing.T) {
			w := invoke(handler, "/v1/responses", `{"model":"example","input":"hello",`+field+`}`)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestResponsesDetectTruncatedStream(t *testing.T) {
	_, handler := fixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n")
	})
	streaming := invoke(handler, "/v1/responses", `{"model":"example","input":"hello","stream":true}`)
	if streaming.Code != http.StatusOK || !strings.Contains(streaming.Body.String(), "event: error") {
		t.Fatalf("truncated stream response = %d %s", streaming.Code, streaming.Body.String())
	}
	buffered := invoke(handler, "/v1/responses", `{"model":"example","input":"hello"}`)
	if buffered.Code != http.StatusBadGateway {
		t.Fatalf("truncated buffered response = %d %s", buffered.Code, buffered.Body.String())
	}
}

func TestResponsesRenewsOnceOnUnauthorized(t *testing.T) {
	p, handler := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, r.Header.Get("Authorization"))
	})
	acquired, rejected := 0, 0
	p.accessToken = func(context.Context) (string, error) {
		acquired++
		return fmt.Sprintf("oauth-token-%d", acquired), nil
	}
	p.rejectToken = func(_ context.Context, rejectedToken string) error {
		rejected++
		if rejectedToken != "oauth-token-1" {
			t.Errorf("rejected token = %q", rejectedToken)
		}
		return nil
	}
	w := invoke(handler, "/v1/responses", `{"model":"example","input":"hello"}`)
	if w.Code != http.StatusUnauthorized || acquired != 2 || rejected != 1 || strings.Contains(w.Body.String(), "oauth-token") {
		t.Fatalf("response = %d %s, acquired = %d, rejected = %d", w.Code, w.Body.String(), acquired, rejected)
	}
}

func TestEmbeddingsPreservesOrderAndDimensionsWithoutCredentials(t *testing.T) {
	const request = `{"model":"embeddinggemma:300m","dimensions":768,"input":["first","second"]}`
	first := make([]float64, 768)
	second := make([]float64, 768)
	first[0], second[0] = 1, 2
	type item struct {
		Index     int       `json:"index"`
		Embedding []float64 `json:"embedding"`
	}
	output, err := json.Marshal(map[string]any{"object": "list", "data": []item{{0, first}, {1, second}}})
	if err != nil {
		t.Fatal(err)
	}
	p, handler := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" || r.Header.Get("Authorization") != "" {
			t.Error("embedding request used the wrong target or carried authorization")
		}
		payload, err := io.ReadAll(r.Body)
		if err != nil || string(payload) != request {
			t.Errorf("embedding payload = %s (%v)", payload, err)
		}
		_, _ = w.Write(output)
	})
	p.accessToken = func(context.Context) (string, error) {
		t.Error("embedding request consulted the ChatGPT token store")
		return "", nil
	}
	w := invoke(handler, "/v1/embeddings", request)
	if w.Code != http.StatusOK || w.Body.String() != string(output) {
		t.Fatalf("response = %d %s", w.Code, w.Body.String())
	}
}
