// Package llm is a small, provider-agnostic chat client. provenstrike uses an
// LLM only to choose what to do next and to explain findings in prose — never
// to decide that a vulnerability exists (the verifier does that) and never to
// run commands (the LLM picks from a fixed menu of scoped actions). Supported
// providers: Anthropic Messages, any OpenAI-compatible /chat/completions
// endpoint, and Ollama. With no provider configured, callers fall back to a
// deterministic planner so the tool works fully offline.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Message is one chat turn.
type Message struct {
	Role    string `json:"role"` // "system", "user", "assistant"
	Content string `json:"content"`
}

// Client talks to one provider.
type Client interface {
	Name() string
	Model() string
	Complete(ctx context.Context, system string, msgs []Message) (string, error)
}

// Config selects a provider.
type Config struct {
	Provider string // "anthropic", "openai", "ollama", or "" (none)
	Model    string
	BaseURL  string
	APIKey   string
	Timeout  time.Duration
}

// ErrNoProvider means no LLM is configured; callers should use the offline
// planner instead.
var ErrNoProvider = errors.New("no LLM provider configured")

// FromEnv builds a client from PROVENSTRIKE_LLM_* environment variables,
// returning ErrNoProvider when none is set.
func FromEnv() (Client, error) {
	cfg := Config{
		Provider: os.Getenv("PROVENSTRIKE_LLM_PROVIDER"),
		Model:    os.Getenv("PROVENSTRIKE_LLM_MODEL"),
		BaseURL:  os.Getenv("PROVENSTRIKE_LLM_BASE_URL"),
		APIKey:   os.Getenv("PROVENSTRIKE_LLM_API_KEY"),
	}
	return New(cfg)
}

// New builds a client from an explicit config.
func New(cfg Config) (Client, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 60 * time.Second
	}
	hc := &http.Client{Timeout: cfg.Timeout}
	switch strings.ToLower(cfg.Provider) {
	case "", "none":
		return nil, ErrNoProvider
	case "anthropic":
		if cfg.Model == "" {
			cfg.Model = "claude-sonnet-5-5"
		}
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.anthropic.com"
		}
		return &anthropic{cfg: cfg, hc: hc}, nil
	case "openai", "openai-compatible":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "https://api.openai.com"
		}
		if cfg.Model == "" {
			cfg.Model = "gpt-4o-mini"
		}
		return &openai{cfg: cfg, hc: hc}, nil
	case "ollama":
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://localhost:11434"
		}
		if cfg.Model == "" {
			cfg.Model = "llama3.1"
		}
		return &ollama{cfg: cfg, hc: hc}, nil
	default:
		return nil, fmt.Errorf("llm: unknown provider %q", cfg.Provider)
	}
}

// --- Anthropic ---

type anthropic struct {
	cfg Config
	hc  *http.Client
}

func (a *anthropic) Name() string  { return "anthropic" }
func (a *anthropic) Model() string { return a.cfg.Model }

func (a *anthropic) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	body := map[string]any{
		"model":      a.cfg.Model,
		"max_tokens": 1024,
		"system":     system,
		"messages":   toRoleMsgs(msgs),
	}
	raw, err := a.post(ctx, a.cfg.BaseURL+"/v1/messages", body, map[string]string{
		"x-api-key":         a.cfg.APIKey,
		"anthropic-version": "2023-06-01",
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", errors.New("anthropic: " + resp.Error.Message)
	}
	var sb strings.Builder
	for _, c := range resp.Content {
		sb.WriteString(c.Text)
	}
	return sb.String(), nil
}

func (a *anthropic) post(ctx context.Context, url string, body any, headers map[string]string) ([]byte, error) {
	return doJSON(ctx, a.hc, url, body, headers)
}

// --- OpenAI-compatible ---

type openai struct {
	cfg Config
	hc  *http.Client
}

func (o *openai) Name() string  { return "openai" }
func (o *openai) Model() string { return o.cfg.Model }

func (o *openai) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	all := append([]Message{{Role: "system", Content: system}}, msgs...)
	body := map[string]any{
		"model":    o.cfg.Model,
		"messages": toRoleMsgs(all),
	}
	raw, err := doJSON(ctx, o.hc, strings.TrimRight(o.cfg.BaseURL, "/")+"/v1/chat/completions", body, map[string]string{
		"Authorization": "Bearer " + o.cfg.APIKey,
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", errors.New("openai: " + resp.Error.Message)
	}
	if len(resp.Choices) == 0 {
		return "", errors.New("openai: empty response")
	}
	return resp.Choices[0].Message.Content, nil
}

// --- Ollama ---

type ollama struct {
	cfg Config
	hc  *http.Client
}

func (o *ollama) Name() string  { return "ollama" }
func (o *ollama) Model() string { return o.cfg.Model }

func (o *ollama) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	all := append([]Message{{Role: "system", Content: system}}, msgs...)
	body := map[string]any{
		"model":    o.cfg.Model,
		"messages": toRoleMsgs(all),
		"stream":   false,
	}
	raw, err := doJSON(ctx, o.hc, strings.TrimRight(o.cfg.BaseURL, "/")+"/api/chat", body, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", errors.New("ollama: " + resp.Error)
	}
	return resp.Message.Content, nil
}

// --- shared ---

func toRoleMsgs(msgs []Message) []map[string]string {
	out := make([]map[string]string, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, map[string]string{"role": m.Role, "content": m.Content})
	}
	return out
}

func doJSON(ctx context.Context, hc *http.Client, url string, body any, headers map[string]string) ([]byte, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return out, fmt.Errorf("llm: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}
