package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewLangFuseTracerRequiresAllFields(t *testing.T) {
	tests := []struct {
		name                       string
		host, publicKey, secretKey string
	}{
		{"missing host", "", "pk", "sk"},
		{"missing public key", "https://cloud.langfuse.com", "", "sk"},
		{"missing secret key", "https://cloud.langfuse.com", "pk", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tr := NewLangFuseTracer(tt.host, tt.publicKey, tt.secretKey, nil); tr != nil {
				t.Errorf("NewLangFuseTracer() = %v, want nil when a required field is empty", tr)
			}
		})
	}
}

func TestLangFuseTracerSendsExpectedRequest(t *testing.T) {
	type captured struct {
		path, auth, ingestVersion string
		body                      otlpTraceRequest
	}
	got := make(chan captured, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var body otlpTraceRequest
		if err := json.Unmarshal(data, &body); err != nil {
			t.Errorf("decoding request body: %v", err)
		}
		got <- captured{path: r.URL.Path, auth: r.Header.Get("Authorization"), ingestVersion: r.Header.Get("x-langfuse-ingestion-version"), body: body}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewLangFuseTracer(srv.URL, "pk-lf-test", "sk-lf-test", nil)
	if tr == nil {
		t.Fatal("NewLangFuseTracer() = nil, want a tracer for valid fields")
	}

	start := time.Now().Add(-2 * time.Second)
	end := time.Now()
	tr.Trace(context.Background(), TraceRecord{
		Name: "threatmodel.generate", Model: "gpt-4o-mini",
		Start: start, End: end,
		System: "sys", User: "usr", Output: "out",
		Usage: Usage{PromptTokens: 7, CompletionTokens: 3},
	})

	select {
	case c := <-got:
		if c.path != "/api/public/otel/v1/traces" {
			t.Errorf("path = %q, want /api/public/otel/v1/traces", c.path)
		}
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("pk-lf-test:sk-lf-test"))
		if c.auth != wantAuth {
			t.Errorf("Authorization = %q, want %q", c.auth, wantAuth)
		}
		if c.ingestVersion != "4" {
			t.Errorf("x-langfuse-ingestion-version = %q, want 4", c.ingestVersion)
		}
		spans := c.body.ResourceSpans[0].ScopeSpans[0].Spans
		if len(spans) != 1 {
			t.Fatalf("got %d spans, want 1", len(spans))
		}
		span := spans[0]
		if span.Name != "threatmodel.generate" {
			t.Errorf("span name = %q, want threatmodel.generate", span.Name)
		}
		if span.Status.Code != otlpStatusCodeOK {
			t.Errorf("status code = %d, want %d (OK) for a successful call", span.Status.Code, otlpStatusCodeOK)
		}
		if len(span.TraceID) != 32 || len(span.SpanID) != 16 {
			t.Errorf("traceId/spanId lengths = %d/%d, want 32/16 hex chars", len(span.TraceID), len(span.SpanID))
		}
		hasModelAttr := false
		for _, a := range span.Attributes {
			if a.Key == "gen_ai.request.model" && a.Value.StringValue == "gpt-4o-mini" {
				hasModelAttr = true
			}
		}
		if !hasModelAttr {
			t.Errorf("attributes = %+v, want a gen_ai.request.model attribute (required for Langfuse to classify this as a generation)", span.Attributes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the trace to be sent")
	}
}

func TestLangFuseTracerMarksFailuresAsError(t *testing.T) {
	got := make(chan otlpTraceRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body otlpTraceRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewLangFuseTracer(srv.URL, "pk", "sk", nil)
	tr.Trace(context.Background(), TraceRecord{Name: "x", Start: time.Now(), End: time.Now(), Err: errBoom})

	select {
	case body := <-got:
		span := body.ResourceSpans[0].ScopeSpans[0].Spans[0]
		if span.Status.Code != otlpStatusCodeError {
			t.Errorf("status code = %d, want %d (Error) for a failed call", span.Status.Code, otlpStatusCodeError)
		}
		if span.Status.Message == "" {
			t.Error("status message is empty, want the error text")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the trace to be sent")
	}
}

func TestLangFuseTracerNilReceiverIsNoOp(t *testing.T) {
	var tr *LangFuseTracer
	// Must not panic.
	tr.Trace(context.Background(), TraceRecord{Name: "x"})
}

var errBoom = &testError{"boom"}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }
