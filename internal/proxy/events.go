package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func serveEvents(w http.ResponseWriter, body io.Reader, stream bool) {
	started := false
	var emit func([]byte) error
	if stream {
		controller := http.NewResponseController(w)
		emit = func(frame []byte) error {
			if !started {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				started = true
			}
			if _, err := w.Write(frame); err != nil {
				return err
			}
			err := controller.Flush()
			if errors.Is(err, http.ErrNotSupported) {
				return nil
			}
			return err
		}
	}
	response, err := readEvents(body, emit)
	if err != nil {
		const message = "ChatGPT response did not complete successfully"
		if !started {
			writeError(w, http.StatusBadGateway, "upstream_error", message)
			return
		}
		// Send an explicit error rather than EOF, which some SDKs accept as success.
		payload, _ := json.Marshal(map[string]any{
			"type": "error", "code": "upstream_error", "message": message,
			"error": map[string]string{"message": message},
		})
		_ = emit([]byte("event: error\ndata: " + string(payload) + "\n\n"))
		return
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}
}

func readEvents(body io.Reader, emit func([]byte) error) (json.RawMessage, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 4096), maxBodyBytes)
	var frame, data bytes.Buffer
	for scanner.Scan() {
		line := scanner.Bytes()
		if frame.Len()+len(line)+1 > maxBodyBytes {
			return nil, errors.New("SSE event exceeds the size limit")
		}
		frame.Write(line)
		frame.WriteByte('\n')
		if len(line) != 0 {
			if value, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				data.Write(bytes.TrimPrefix(value, []byte(" ")))
				data.WriteByte('\n')
			}
			continue
		}

		var response json.RawMessage
		if data.Len() > 0 {
			var event struct {
				Type     string          `json:"type"`
				Response json.RawMessage `json:"response"`
			}
			if err := json.Unmarshal(data.Bytes(), &event); err != nil || event.Type == "" {
				return nil, errors.New("invalid Responses event")
			}
			switch event.Type {
			case "response.completed", "response.incomplete":
				response = bytes.TrimSpace(event.Response)
				if len(response) == 0 || response[0] != '{' {
					return nil, errors.New("terminal Responses event has no response object")
				}
			case "response.failed", "error":
				return nil, errors.New("Responses API returned an error")
			}
		}
		// Only forward validated events and SSE keepalive comments. An untyped
		// HTML or JSON body must not start a successful stream.
		if emit != nil && (data.Len() > 0 || bytes.HasPrefix(frame.Bytes(), []byte(":"))) {
			if err := emit(frame.Bytes()); err != nil {
				return nil, err
			}
		}
		if len(response) > 0 {
			return response, nil
		}
		frame.Reset()
		data.Reset()
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("Responses event stream ended without a terminal response")
}
