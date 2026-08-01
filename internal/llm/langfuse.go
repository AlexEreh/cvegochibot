package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// LangFuseTracer sends one OTLP (OpenTelemetry) span per LLM call to
// Langfuse's trace-ingestion endpoint. Langfuse has no official Go SDK; its
// documented integration path for Go is "point a standard OTLP/HTTP
// exporter at our endpoint with GenAI semantic-convention attributes; any
// span carrying a `model`-shaped attribute is tracked as a generation" —
// this hand-rolls just that one JSON payload rather than pulling in the
// full go.opentelemetry.io/otel SDK for a single span type, keeping the
// dependency (and SCA/audit) footprint of this feature to zero new modules.
type LangFuseTracer struct {
	endpoint   string // host + "/api/public/otel/v1/traces"
	authHeader string // "Basic " + base64(publicKey:secretKey)
	http       *http.Client
	logger     *slog.Logger
}

// NewLangFuseTracer builds a tracer posting to host (e.g.
// "https://cloud.langfuse.com"). Returns nil if host, publicKey, or
// secretKey is empty, so callers can pass the result straight through as a
// (possibly nil) Tracer without a separate "is it configured" branch.
func NewLangFuseTracer(host, publicKey, secretKey string, logger *slog.Logger) *LangFuseTracer {
	if host == "" || publicKey == "" || secretKey == "" {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	auth := base64.StdEncoding.EncodeToString([]byte(publicKey + ":" + secretKey))
	return &LangFuseTracer{
		endpoint:   trimTrailingSlash(host) + "/api/public/otel/v1/traces",
		authHeader: "Basic " + auth,
		http:       &http.Client{Timeout: 10 * time.Second},
		logger:     logger,
	}
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// Trace implements Tracer. It sends the span in the background: a slow or
// unreachable Langfuse must never add latency to (or fail) the LLM call it
// describes, so it uses its own timeout budget rather than ctx, which may
// already be near cancellation by the time the caller's request completes.
func (t *LangFuseTracer) Trace(_ context.Context, r TraceRecord) {
	if t == nil {
		return
	}
	// #nosec G118 -- deliberately not deriving from the request-scoped ctx
	// parameter: it may already be cancelled by the time this goroutine
	// runs (the caller's HTTP handler can return as soon as Complete
	// does), and tracing must not depend on the original request
	// outliving its own completion. See the doc comment above.
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := t.send(bgCtx, r); err != nil {
			t.logger.Warn("sending Langfuse trace", "error", err)
		}
	}()
}

func (t *LangFuseTracer) send(ctx context.Context, r TraceRecord) error {
	body, err := json.Marshal(otlpRequest(r))
	if err != nil {
		return fmt.Errorf("encoding trace: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", t.authHeader)
	req.Header.Set("x-langfuse-ingestion-version", "4")

	resp, err := t.http.Do(req)
	if err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// --- minimal OTLP/HTTP JSON encoding (see https://opentelemetry.io/docs/specs/otlp/) ---

type otlpTraceRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpAttribute `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID           string          `json:"traceId"`
	SpanID            string          `json:"spanId"`
	Name              string          `json:"name"`
	Kind              int             `json:"kind"`
	StartTimeUnixNano string          `json:"startTimeUnixNano"`
	EndTimeUnixNano   string          `json:"endTimeUnixNano"`
	Attributes        []otlpAttribute `json:"attributes"`
	Status            otlpStatus      `json:"status"`
}

type otlpStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type otlpAttribute struct {
	Key   string        `json:"key"`
	Value otlpAttrValue `json:"value"`
}

type otlpAttrValue struct {
	StringValue string `json:"stringValue,omitempty"`
	IntValue    string `json:"intValue,omitempty"`
}

const (
	otlpSpanKindClient  = 3
	otlpStatusCodeOK    = 1
	otlpStatusCodeError = 2
)

func strAttr(key, value string) otlpAttribute {
	return otlpAttribute{Key: key, Value: otlpAttrValue{StringValue: value}}
}

func intAttr(key string, value int) otlpAttribute {
	return otlpAttribute{Key: key, Value: otlpAttrValue{IntValue: strconv.Itoa(value)}}
}

func otlpRequest(r TraceRecord) otlpTraceRequest {
	attrs := []otlpAttribute{
		strAttr("gen_ai.request.model", r.Model),
		strAttr("gen_ai.response.model", r.Model),
		strAttr("gen_ai.prompt", r.System+"\n\n"+r.User),
		strAttr("gen_ai.completion", r.Output),
		intAttr("gen_ai.usage.input_token_count", r.Usage.PromptTokens),
		intAttr("gen_ai.usage.output_token_count", r.Usage.CompletionTokens),
	}

	status := otlpStatus{Code: otlpStatusCodeOK}
	if r.Err != nil {
		status = otlpStatus{Code: otlpStatusCodeError, Message: r.Err.Error()}
	}

	return otlpTraceRequest{
		ResourceSpans: []otlpResourceSpans{{
			Resource: otlpResource{Attributes: []otlpAttribute{strAttr("service.name", "cvegochibot")}},
			ScopeSpans: []otlpScopeSpans{{
				Scope: otlpScope{Name: "cvegochibot/llm"},
				Spans: []otlpSpan{{
					TraceID:           randomHexID(16),
					SpanID:            randomHexID(8),
					Name:              r.Name,
					Kind:              otlpSpanKindClient,
					StartTimeUnixNano: strconv.FormatInt(r.Start.UnixNano(), 10),
					EndTimeUnixNano:   strconv.FormatInt(r.End.UnixNano(), 10),
					Attributes:        attrs,
					Status:            status,
				}},
			}},
		}},
	}
}

// randomHexID returns n random bytes hex-encoded, for OTLP trace/span IDs
// (16 and 8 bytes respectively). Falls back to an all-zero ID — invalid as
// a real trace/span ID, but harmless here since a failed trace send is
// already just logged and dropped — if the system RNG is unavailable.
func randomHexID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString(make([]byte, n))
	}
	return hex.EncodeToString(b)
}
