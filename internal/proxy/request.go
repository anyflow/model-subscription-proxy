package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ChatGPT plan inference requires a group for ungrouped function and custom tools.
const toolNamespace = "client_tools"

func normalizeResponses(body []byte) ([]byte, bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var request map[string]any
	if err := decoder.Decode(&request); err != nil || request == nil {
		return nil, false, errors.New("request body must be a JSON object")
	}
	if model, _ := request["model"].(string); strings.TrimSpace(model) == "" {
		return nil, false, errors.New("model is required")
	}
	stream, isBool := request["stream"].(bool)
	if request["stream"] != nil && !isBool {
		return nil, false, errors.New("stream must be a boolean")
	}
	// These fields cannot be applied to the subscription Responses endpoint.
	for _, field := range []string{
		"background", "conversation", "max_output_tokens", "max_tool_calls",
		"metadata", "moderation", "multi_agent", "previous_response_id", "prompt",
		"prompt_cache_retention", "safety_identifier", "temperature", "top_logprobs",
		"top_p", "truncation", "user",
	} {
		if request[field] != nil {
			return nil, false, fmt.Errorf("%s is unavailable for ChatGPT subscription inference", field)
		}
		delete(request, field)
	}

	namespaces, err := namespaceTools(request)
	if err != nil {
		return nil, false, err
	}
	input, err := normalizeInput(request["input"], namespaces)
	if err != nil {
		return nil, false, err
	}
	request["input"] = input
	request["store"] = false
	request["stream"] = true
	payload, err := json.Marshal(request)
	return payload, stream, err
}

func namespaceTools(request map[string]any) (map[string]string, error) {
	namespaces := make(map[string]string)
	if request["tools"] == nil {
		delete(request, "tools")
		return namespaces, nil
	}
	tools, ok := request["tools"].([]any)
	if !ok {
		return nil, errors.New("tools must be an array")
	}
	var flat, output []any
	var group map[string]any
	for _, raw := range tools {
		tool, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("each tool must be an object")
		}
		switch tool["type"] {
		case "function", "custom":
			if err := registerTool(namespaces, tool, toolNamespace); err != nil {
				return nil, err
			}
			flat = append(flat, tool)
		case "namespace":
			name, _ := tool["name"].(string)
			nested, _ := tool["tools"].([]any)
			if name == "" || len(nested) == 0 {
				return nil, errors.New("tool namespaces require a name and a nonempty tools array")
			}
			if name == toolNamespace {
				if group != nil {
					return nil, fmt.Errorf("the %q tool namespace can be declared only once", toolNamespace)
				}
				group = tool
			}
			for _, rawNested := range nested {
				nestedTool, ok := rawNested.(map[string]any)
				if !ok || (nestedTool["type"] != "function" && nestedTool["type"] != "custom") {
					return nil, errors.New("a tool namespace may contain only function and custom tools")
				}
				if err := registerTool(namespaces, nestedTool, name); err != nil {
					return nil, err
				}
			}
			output = append(output, tool)
		case "web_search", "web_search_preview":
			output = append(output, tool)
		default:
			kind, _ := tool["type"].(string)
			return nil, fmt.Errorf("tool type %q is unavailable for ChatGPT subscription inference", kind)
		}
	}
	if len(flat) > 0 {
		if group == nil {
			output = append(output, map[string]any{
				"type": "namespace", "name": toolNamespace, "description": "Tools supplied by the caller.", "tools": flat,
			})
		} else {
			group["tools"] = append(group["tools"].([]any), flat...)
		}
	}
	if len(output) > 0 {
		request["tools"] = output
	}
	return namespaces, nil
}

func registerTool(namespaces map[string]string, tool map[string]any, namespace string) error {
	name, _ := tool["name"].(string)
	if name == "" {
		return errors.New("function and custom tools require a name")
	}
	if _, exists := namespaces[name]; exists {
		return fmt.Errorf("tool %q must have a unique name", name)
	}
	namespaces[name] = namespace
	return nil
}

func normalizeInput(value any, namespaces map[string]string) ([]any, error) {
	if prompt, ok := value.(string); ok {
		return []any{map[string]any{"role": "user", "content": prompt}}, nil
	}
	input, ok := value.([]any)
	if !ok {
		return nil, errors.New("input must contain the conversation history")
	}
	for _, raw := range input {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("each input item must be an object")
		}
		if item["role"] == "system" {
			item["role"] = "developer"
		}
		switch item["type"] {
		case "function_call", "custom_tool_call":
			setNamespace(item, namespaces)
		case "item_reference":
			return nil, errors.New("stored item references are unavailable for ChatGPT subscription inference")
		}
	}
	return input, nil
}

func setNamespace(item map[string]any, namespaces map[string]string) {
	if item["namespace"] != nil {
		return
	}
	name, _ := item["name"].(string)
	if namespace, ok := namespaces[name]; ok {
		item["namespace"] = namespace
	}
}
