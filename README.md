# Kunci SSO Go SDK

Official Go SDK for integrating with Kunci Single Sign-On (SSO) (OAuth 2.0 PKCE).

## Features

- Thread-safe HTTP Client logic.
- Cryptographically secure PKCE S256 helper (`GeneratePKCE`).
- Redirection URL construction.
- State verification logic (CSRF Protection).
- JSON-based token & profile exchange.

## Installation

```bash
go get github.com/Kunci-Transformasi-Digital/kunci-sso-sdk-go
```

## Usage

### 1. Initialization

Initialize the client with your credentials:

```go
import "github.com/Kunci-Transformasi-Digital/kunci-sso-sdk-go"

ssoClient, err := sso.NewClient(sso.Config{
    ClientID:     "your-client-id",
    ClientSecret: "your-client-secret",
    RedirectURI:  "https://your-site.com/oauth/callback",
    CentralURL:   "https://kunci.co.id",        // optional
    PortalURL:    "https://kunci.co.id/portal",  // optional
})
```

### 2. Initiate SSO Login Flow

Generate PKCE, save the state/verifier in the session, and redirect the user:

```go
// 1. Generate verifier & challenge
pkce, err := ssoClient.GeneratePKCE()
if err != nil {
    log.Fatal(err)
}

// Save in session
session.Set("sso_state", state)
session.Set("sso_code_verifier", pkce.CodeVerifier)

// 2. Build redirect URL
redirectURL := ssoClient.GetAuthorizationURL(state, pkce.CodeChallenge, []string{"profile", "email"})

// Redirect user to redirectURL
```

### 3. Handle Callback & Profile Exchange

Extract callback query parameters, validate state, and call exchange API:

```go
code := r.URL.Query().Get("code")
receivedState := r.URL.Query().Get("state")

savedState := session.Get("sso_state")
savedVerifier := session.Get("sso_code_verifier")

// Validate state
if !ssoClient.ValidateState(savedState, receivedState) {
    http.Error(w, "Invalid state", http.StatusForbidden)
    return
}

// Exchange code for user profile
userProfile, err := ssoClient.ExchangeCodeForUser(code, savedVerifier)
if err != nil {
    http.Error(w, err.Error(), http.StatusInternalServerError)
    return
}

fmt.Printf("Logged in: %s (%s)\n", userProfile.Name, userProfile.Email)
```

## License

MIT License.
