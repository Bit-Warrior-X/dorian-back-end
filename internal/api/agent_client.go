package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

type AgentClient struct {
	scheme      string
	port        string
	l4Path      string
	optionsPath string
	token       string
	httpClient  *http.Client
}

type AgentResponseError struct {
	StatusCode int
	Body       string
}

func (err AgentResponseError) Error() string {
	if err.Body == "" {
		return fmt.Sprintf("agent returned status %d", err.StatusCode)
	}
	return fmt.Sprintf("agent returned status %d: %s", err.StatusCode, err.Body)
}

func NewAgentClient(cfg config.Config) *AgentClient {
	scheme := strings.TrimSpace(cfg.AgentScheme)
	if scheme == "" {
		scheme = "http"
	}

	l4Path := strings.TrimSpace(cfg.AgentL4Path)
	if l4Path == "" {
		l4Path = "/l4_firewall_data"
	}
	if !strings.HasPrefix(l4Path, "/") {
		l4Path = "/" + l4Path
	}

	optionsPath := strings.TrimSpace(cfg.AgentL4OptionsPath)
	if optionsPath == "" {
		optionsPath = "/API/L4/options"
	}
	if !strings.HasPrefix(optionsPath, "/") {
		optionsPath = "/" + optionsPath
	}

	timeoutSeconds := cfg.AgentTimeoutSeconds
	if timeoutSeconds <= 0 {
		timeoutSeconds = 5
	}

	return &AgentClient{
		scheme:      scheme,
		port:        strings.TrimSpace(cfg.AgentPort),
		l4Path:      l4Path,
		optionsPath: optionsPath,
		token:       cfg.AgentToken,
		httpClient: &http.Client{
			Timeout: time.Duration(timeoutSeconds) * time.Second,
		},
	}
}

type agentAuthPayload struct {
	Token string `json:"token,omitempty"`
}

type agentL4Payload struct {
	Token string `json:"token,omitempty"`
	store.L4Config
}

type agentL4AddWhiteIPPayload struct {
	Token string `json:"token,omitempty"`
	IP    string `json:"ip"`
}

type L4Options struct {
	Interfaces             []string            `json:"interfaces"`
	AttachModes            []string            `json:"attachModes"`
	AttachModesByInterface map[string][]string `json:"attachModesByInterface"`
}

// Angelos L4 routes.
const (
	agentAddWhiteIPPath    = "/API/L4/add_white_ip"
	agentRemoveWhiteIPPath = "/API/L4/remove_white_ip"
	agentClearWhiteIPPath  = "/API/L4/remove_white_ip_all"
	agentAddBlackIPPath    = "/API/L4/add_block_ip"
	agentRemoveBlackIPPath = "/API/L4/remove_block_ip"
	agentClearBlackIPPath  = "/API/L4/remove_block_ip_all"
)

// bodyToken is the token to embed in an L4 request body: the edge's own token
// (falling back to AGENT_TOKEN) for legacy edges, and nothing for edges that
// authenticate by signature only.
func (client *AgentClient) bodyToken(edgeToken string) string {
	edgeToken = strings.TrimSpace(edgeToken)
	if edgeUsesHMACOnly(edgeToken) {
		return ""
	}
	if edgeToken != "" {
		return edgeToken
	}
	return strings.TrimSpace(client.token)
}

// post sends one L4 request. It is always signed with the edge token (older
// Angelos ignores the headers); the AGENT_TOKEN bearer header is only sent to
// legacy edges. A non-2xx answer becomes AgentResponseError.
func (client *AgentClient) post(ctx context.Context, serverIP, edgeToken, path string, payload any) (*http.Response, error) {
	serverIP = strings.TrimSpace(serverIP)
	if serverIP == "" {
		return nil, fmt.Errorf("server IP is empty")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode payload: %w", err)
	}
	targetHost := serverIP
	if client.port != "" {
		targetHost = net.JoinHostPort(serverIP, client.port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.scheme+"://"+targetHost+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	edgeToken = strings.TrimSpace(edgeToken)
	signEdgeRequest(req, edgeToken, body, time.Now())
	if client.token != "" && !edgeUsesHMACOnly(edgeToken) {
		req.Header.Set("Authorization", "Bearer "+client.token)
	}

	resp, err := client.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agent request failed: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		defer resp.Body.Close()
		limited, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		text := strings.TrimSpace(string(limited))
		if msg, ok := edgeAuthErrorMessage(resp.StatusCode, text); ok {
			text = msg
		}
		return nil, AgentResponseError{StatusCode: resp.StatusCode, Body: text}
	}
	return resp, nil
}

func (client *AgentClient) postNoContent(ctx context.Context, serverIP, edgeToken, path string, payload any) error {
	resp, err := client.post(ctx, serverIP, edgeToken, path, payload)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (client *AgentClient) PushL4(ctx context.Context, serverIP string, token string, payload store.L4Config) error {
	return client.postNoContent(ctx, serverIP, token, client.l4Path, agentL4Payload{
		Token:    client.bodyToken(token),
		L4Config: payload,
	})
}

func (client *AgentClient) FetchL4Options(ctx context.Context, serverIP string, token string) (L4Options, error) {
	resp, err := client.post(ctx, serverIP, token, client.optionsPath, agentAuthPayload{Token: client.bodyToken(token)})
	if err != nil {
		return L4Options{}, err
	}
	defer resp.Body.Close()
	var options L4Options
	if err := json.NewDecoder(resp.Body).Decode(&options); err != nil {
		return L4Options{}, fmt.Errorf("decode response: %w", err)
	}
	return options, nil
}

func (client *AgentClient) postIP(ctx context.Context, serverIP, token, path, ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("ip is empty")
	}
	return client.postNoContent(ctx, serverIP, token, path, agentL4AddWhiteIPPayload{Token: client.bodyToken(token), IP: ip})
}

func (client *AgentClient) AddL4WhitelistIP(ctx context.Context, serverIP string, token string, ip string) error {
	return client.postIP(ctx, serverIP, token, agentAddWhiteIPPath, ip)
}

func (client *AgentClient) AddL4BlacklistIP(ctx context.Context, serverIP string, token string, ip string) error {
	return client.postIP(ctx, serverIP, token, agentAddBlackIPPath, ip)
}

func (client *AgentClient) RemoveL4BlacklistIP(ctx context.Context, serverIP string, token string, ip string) error {
	return client.postIP(ctx, serverIP, token, agentRemoveBlackIPPath, ip)
}

func (client *AgentClient) RemoveL4WhitelistIP(ctx context.Context, serverIP string, token string, ip string) error {
	return client.postIP(ctx, serverIP, token, agentRemoveWhiteIPPath, ip)
}

func (client *AgentClient) ClearL4Blacklist(ctx context.Context, serverIP string, token string) error {
	return client.postNoContent(ctx, serverIP, token, agentClearBlackIPPath, agentAuthPayload{Token: client.bodyToken(token)})
}

func (client *AgentClient) ClearL4Whitelist(ctx context.Context, serverIP string, token string) error {
	return client.postNoContent(ctx, serverIP, token, agentClearWhiteIPPath, agentAuthPayload{Token: client.bodyToken(token)})
}
