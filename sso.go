package sso

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Config struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	CentralURL   string // Opsional, default https://kunci.co.id
	PortalURL    string // Opsional, default https://kunci.co.id/portal
}

type PKCEPair struct {
	CodeVerifier  string `json:"code_verifier"`
	CodeChallenge string `json:"code_challenge"`
}

type UserProfile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Email           string   `json:"email"`
	DisplayPhotoURL *string  `json:"display_photo_url"`
	Roles           []string `json:"roles"`
}

type Client struct {
	config Config
	client *http.Client
}

// NewClient membuat instance baru Kunci SSO Client.
func NewClient(config Config) (*Client, error) {
	if config.ClientID == "" {
		return nil, errors.New("client_id is required")
	}
	if config.RedirectURI == "" {
		return nil, errors.New("redirect_uri is required")
	}
	if config.CentralURL == "" {
		config.CentralURL = "https://kunci.co.id"
	}
	if config.PortalURL == "" {
		config.PortalURL = "https://kunci.co.id/portal"
	}

	config.CentralURL = strings.TrimSuffix(config.CentralURL, "/")
	config.PortalURL = strings.TrimSuffix(config.PortalURL, "/")

	return &Client{
		config: config,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}, nil
}

// GeneratePKCE membuat code_verifier dan code_challenge untuk PKCE S256.
func (c *Client) GeneratePKCE() (PKCEPair, error) {
	verifierBytes := make([]byte, 48)
	if _, err := rand.Read(verifierBytes); err != nil {
		return PKCEPair{}, fmt.Errorf("failed to generate random bytes: %w", err)
	}

	codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)

	hash := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(hash[:])

	return PKCEPair{
		CodeVerifier:  codeVerifier,
		CodeChallenge: codeChallenge,
	}, nil
}

// GetAuthorizationURL membuat URL redirect otorisasi pengguna.
func (c *Client) GetAuthorizationURL(state, codeChallenge string, scopes []string) string {
	if len(scopes) == 0 {
		scopes = []string{"profile", "email"}
	}

	params := url.Values{}
	params.Set("client_id", c.config.ClientID)
	params.Set("redirect_uri", c.config.RedirectURI)
	params.Set("response_type", "code")
	params.Set("scope", strings.Join(scopes, " "))
	params.Set("code_challenge", codeChallenge)
	params.Set("code_challenge_method", "S256")
	params.Set("state", state)

	return fmt.Sprintf("%s/oauth/authorize?%s", c.config.PortalURL, params.Encode())
}

type exchangeRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
}

type exchangeResponse struct {
	Status  string       `json:"status"`
	Message string       `json:"message"`
	User    *UserProfile `json:"user"`
}

// ExchangeCodeForUser menukar authorization code dengan profil user dari portal pusat.
func (c *Client) ExchangeCodeForUser(code, codeVerifier string) (*UserProfile, error) {
	if code == "" {
		return nil, errors.New("code is required")
	}
	if codeVerifier == "" {
		return nil, errors.New("code_verifier is required")
	}

	reqBody := exchangeRequest{
		ClientID:     c.config.ClientID,
		ClientSecret: c.config.ClientSecret,
		Code:         code,
		CodeVerifier: codeVerifier,
		RedirectURI:  c.config.RedirectURI,
	}

	jsonBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request body: %w", err)
	}

	exchangeURL := fmt.Sprintf("%s/sso/exchange", c.config.CentralURL)
	req, err := http.NewRequest(http.MethodPost, exchangeURL, bytes.NewBuffer(jsonBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create http request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request to central server: %w", err)
	}
	defer resp.Body.Close()

	var apiResp exchangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, fmt.Errorf("failed to decode server response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		if apiResp.Message != "" {
			return nil, errors.New(apiResp.Message)
		}
		return nil, fmt.Errorf("central server returned status code %d", resp.StatusCode)
	}

	if apiResp.User == nil {
		return nil, errors.New("invalid response: user profile missing")
	}

	return apiResp.User, nil
}

// ValidateState memeriksa kecocokan parameter state (CSRF Protection).
func (c *Client) ValidateState(sessionState, receivedState string) bool {
	if sessionState == "" || receivedState == "" {
		return false
	}
	return sessionState == receivedState
}
