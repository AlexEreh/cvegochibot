// Package llm implements a minimal OpenAI-compatible chat completions
// client (works against OpenAI itself, or any self-hosted/proxy server
// implementing the same REST shape — vLLM, Ollama, LiteLLM, etc.), with
// optional tracing of every call.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Usage reports token accounting for one completion, as returned by the
// API (zero values if the server doesn't report it).
type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

// Tracer receives one record per Complete call, after it finishes
// (successfully or not). Implementations must not block the caller for
// long or panic; Client treats tracing as strictly best-effort and never
// lets it affect Complete's own result.
type Tracer interface {
	Trace(ctx context.Context, r TraceRecord)
}

// TraceRecord describes one completed (or failed) LLM call.
type TraceRecord struct {
	Name       string
	Model      string
	Start, End time.Time
	System     string
	User       string
	Output     string
	Usage      Usage
	Err        error
}

// Client calls an OpenAI-compatible /chat/completions endpoint.
type Client struct {
	baseURL string
	apiKey  string
	model   string
	http    *http.Client
	tracer  Tracer
}

// New builds a Client. baseURL is the API root (e.g.
// "https://api.openai.com/v1"); tracer may be nil to disable tracing.
func New(baseURL, apiKey, model string, timeout time.Duration, tracer Tracer) *Client {
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		apiKey:  apiKey,
		model:   model,
		http:    &http.Client{Timeout: timeout},
		tracer:  tracer,
	}
}

// Configured reports whether c has enough to actually make requests (a base
// URL, API key, and model were all supplied).
func (c *Client) Configured() bool {
	return c != nil && c.baseURL != "" && c.apiKey != "" && c.model != ""
}

type chatRequest struct {
	Model          string         `json:"model"`
	Messages       []chatMessage  `json:"messages"`
	ResponseFormat responseFormat `json:"response_format"`
	Temperature    float64        `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responseFormat struct {
	Type string `json:"type"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Complete sends a single system+user turn and returns the model's raw text
// response, requesting JSON-object output (name identifies the call in
// traces, e.g. "threatmodel.generate").
func (c *Client) Complete(ctx context.Context, name, system, user string) (string, Usage, error) {
	start := time.Now()
	content, usage, err := c.complete(ctx, system, user)
	if c.tracer != nil {
		c.tracer.Trace(ctx, TraceRecord{
			Name: name, Model: c.model, Start: start, End: time.Now(),
			System: system, User: user, Output: content, Usage: usage, Err: err,
		})
	}
	return content, usage, err
}

func (c *Client) complete(ctx context.Context, system, user string) (string, Usage, error) {
	body, err := json.Marshal(chatRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		ResponseFormat: responseFormat{Type: "json_object"},
		Temperature:    0.2,
	})
	if err != nil {
		return "", Usage{}, fmt.Errorf("llm: encoding request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", Usage{}, fmt.Errorf("llm: building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", Usage{}, fmt.Errorf("llm: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", Usage{}, fmt.Errorf("llm: reading response: %w", err)
	}

	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return "", Usage{}, fmt.Errorf("llm: decoding response (status %d): %w", resp.StatusCode, err)
	}
	if cr.Error != nil {
		return "", Usage{}, fmt.Errorf("llm: API error (status %d): %s", resp.StatusCode, cr.Error.Message)
	}
	if resp.StatusCode != http.StatusOK {
		return "", Usage{}, fmt.Errorf("llm: unexpected status %d", resp.StatusCode)
	}
	if len(cr.Choices) == 0 {
		return "", Usage{}, fmt.Errorf("llm: response contained no choices")
	}

	usage := Usage{PromptTokens: cr.Usage.PromptTokens, CompletionTokens: cr.Usage.CompletionTokens, TotalTokens: cr.Usage.TotalTokens}
	return cr.Choices[0].Message.Content, usage, nil
}
