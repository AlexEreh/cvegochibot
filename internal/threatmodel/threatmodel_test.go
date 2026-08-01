package threatmodel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alexereshkin/cvegochibot/internal/llm"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) *llm.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return llm.New(srv.URL, "sk-test", "gpt-4o-mini", 10*time.Second, nil)
}

func llmContent(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func chatResponseBody(t *testing.T, content string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": content}}},
		"usage":   map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGenerateParsesWellFormedResponse(t *testing.T) {
	content := llmContent(t, rawResult{
		IntruderModel: "  Внешний нарушитель с базовым потенциалом...  ",
		ThreatModel:   "1. Эксплуатация уязвимости nginx...",
		Keywords:      []string{"Nginx", "PostgreSQL", "nginx", "  "},
	})
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(chatResponseBody(t, content))
	})

	g := New(client)
	result, err := g.Generate(context.Background(), "веб-сервис на nginx + postgres")
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}

	if result.IntruderModel != "Внешний нарушитель с базовым потенциалом..." {
		t.Errorf("IntruderModel = %q, want trimmed", result.IntruderModel)
	}
	if result.ThreatModel == "" {
		t.Error("ThreatModel is empty")
	}
	wantKeywords := []string{"nginx", "postgresql"}
	if len(result.Keywords) != len(wantKeywords) {
		t.Fatalf("Keywords = %v, want %v (deduped/lowercased/trimmed)", result.Keywords, wantKeywords)
	}
	for i, kw := range wantKeywords {
		if result.Keywords[i] != kw {
			t.Errorf("Keywords[%d] = %q, want %q", i, result.Keywords[i], kw)
		}
	}
}

func TestGenerateRejectsNonJSONResponse(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(chatResponseBody(t, "конечно, вот анализ: ..."))
	})

	g := New(client)
	if _, err := g.Generate(context.Background(), "описание"); err == nil {
		t.Fatal("Generate() expected an error for a non-JSON response, got nil")
	}
}

func TestGenerateRejectsMissingRequiredFields(t *testing.T) {
	content := llmContent(t, rawResult{IntruderModel: "", ThreatModel: "", Keywords: []string{"nginx"}})
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(chatResponseBody(t, content))
	})

	g := New(client)
	if _, err := g.Generate(context.Background(), "описание"); err == nil {
		t.Fatal("Generate() expected an error when intruder_model/threat_model are empty, got nil")
	}
}

func TestGenerateReturnsErrNotConfigured(t *testing.T) {
	g := New(llm.New("", "", "", time.Second, nil))
	if _, err := g.Generate(context.Background(), "описание"); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Generate() error = %v, want ErrNotConfigured", err)
	}
}

func TestGenerateNilGeneratorIsNotConfigured(t *testing.T) {
	var g *Generator
	if g.Configured() {
		t.Error("Configured() on a nil *Generator = true, want false")
	}
}

func TestGenerateRejectsEmptyDescription(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("LLM should not be called for an empty description")
	})
	g := New(client)
	if _, err := g.Generate(context.Background(), "   "); err == nil {
		t.Fatal("Generate() expected an error for a blank description, got nil")
	}
}

func TestGenerateSendsDescriptionAsUserMessageAndTruncatesLongInput(t *testing.T) {
	var gotUser string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		for _, m := range req.Messages {
			if m.Role == "user" {
				gotUser = m.Content
			}
		}
		_, _ = w.Write(chatResponseBody(t, llmContent(t, rawResult{IntruderModel: "x", ThreatModel: "y", Keywords: []string{"z"}})))
	})

	g := New(client)
	longDesc := strings.Repeat("a", maxDescriptionRunes+500)
	if _, err := g.Generate(context.Background(), longDesc); err != nil {
		t.Fatal(err)
	}
	if len([]rune(gotUser)) > maxDescriptionRunes+1 { // +1 for the truncation ellipsis
		t.Errorf("sent description length = %d runes, want capped near %d", len([]rune(gotUser)), maxDescriptionRunes)
	}
}
