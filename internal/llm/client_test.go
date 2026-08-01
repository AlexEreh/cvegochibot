package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCompleteReturnsContentAndUsage(t *testing.T) {
	var gotReq chatRequest
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Fatalf("decoding request: %v", err)
		}
		_, _ = w.Write([]byte(`{
			"choices": [{"message": {"role": "assistant", "content": "{\"keywords\":[\"nginx\"]}"}}],
			"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
		}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "sk-test", "gpt-4o-mini", 10*time.Second, nil)
	content, usage, err := c.Complete(context.Background(), "test.call", "system prompt", "user prompt")
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	if content != `{"keywords":["nginx"]}` {
		t.Errorf("content = %q", content)
	}
	if usage != (Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}) {
		t.Errorf("usage = %+v", usage)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("Authorization header = %q, want Bearer sk-test", gotAuth)
	}
	if gotReq.Model != "gpt-4o-mini" {
		t.Errorf("request model = %q, want gpt-4o-mini", gotReq.Model)
	}
	if len(gotReq.Messages) != 2 || gotReq.Messages[0].Role != "system" || gotReq.Messages[1].Role != "user" {
		t.Errorf("messages = %+v, want [system, user]", gotReq.Messages)
	}
	if gotReq.ResponseFormat.Type != "json_object" {
		t.Errorf("response_format.type = %q, want json_object", gotReq.ResponseFormat.Type)
	}
}

func TestCompleteReturnsAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error": {"message": "invalid api key"}}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "bad-key", "gpt-4o-mini", 10*time.Second, nil)
	_, _, err := c.Complete(context.Background(), "test.call", "sys", "usr")
	if err == nil {
		t.Fatal("Complete() expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "invalid api key") {
		t.Errorf("error = %v, want it to mention the API's message", err)
	}
}

func TestCompleteReturnsErrorOnNoChoices(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices": []}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "sk-test", "gpt-4o-mini", 10*time.Second, nil)
	_, _, err := c.Complete(context.Background(), "test.call", "sys", "usr")
	if err == nil {
		t.Fatal("Complete() expected an error for an empty choices list, got nil")
	}
}

func TestCompleteInvokesTracer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}}`))
	}))
	defer srv.Close()

	tracer := &fakeTracer{}
	c := New(srv.URL, "sk-test", "gpt-4o-mini", 10*time.Second, tracer)
	if _, _, err := c.Complete(context.Background(), "test.call", "sys prompt", "usr prompt"); err != nil {
		t.Fatal(err)
	}

	if len(tracer.records) != 1 {
		t.Fatalf("got %d trace records, want 1", len(tracer.records))
	}
	rec := tracer.records[0]
	if rec.Name != "test.call" || rec.Model != "gpt-4o-mini" || rec.Output != "ok" {
		t.Errorf("trace record = %+v, unexpected fields", rec)
	}
	if rec.System != "sys prompt" || rec.User != "usr prompt" {
		t.Errorf("trace record prompts = %+v, want the actual system/user text", rec)
	}
	if rec.Err != nil {
		t.Errorf("trace record Err = %v, want nil on success", rec.Err)
	}
}

func TestCompleteTracesFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error": {"message": "boom"}}`))
	}))
	defer srv.Close()

	tracer := &fakeTracer{}
	c := New(srv.URL, "sk-test", "gpt-4o-mini", 10*time.Second, tracer)
	if _, _, err := c.Complete(context.Background(), "test.call", "sys", "usr"); err == nil {
		t.Fatal("expected an error")
	}

	if len(tracer.records) != 1 {
		t.Fatalf("got %d trace records, want 1", len(tracer.records))
	}
	if tracer.records[0].Err == nil {
		t.Error("trace record Err = nil, want the failure to be recorded")
	}
}

func TestConfigured(t *testing.T) {
	var nilClient *Client
	if nilClient.Configured() {
		t.Error("Configured() on a nil *Client = true, want false")
	}

	tests := []struct {
		name                   string
		baseURL, apiKey, model string
		want                   bool
	}{
		{"all set", "https://api.openai.com/v1", "sk-x", "gpt-4o-mini", true},
		{"missing key", "https://api.openai.com/v1", "", "gpt-4o-mini", false},
		{"missing model", "https://api.openai.com/v1", "sk-x", "", false},
		{"missing base url", "", "sk-x", "gpt-4o-mini", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(tt.baseURL, tt.apiKey, tt.model, time.Second, nil)
			if got := c.Configured(); got != tt.want {
				t.Errorf("Configured() = %v, want %v", got, tt.want)
			}
		})
	}
}

type fakeTracer struct {
	records []TraceRecord
}

func (f *fakeTracer) Trace(_ context.Context, r TraceRecord) {
	f.records = append(f.records, r)
}
