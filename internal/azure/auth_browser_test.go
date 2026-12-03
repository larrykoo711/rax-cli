package azure

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestResolveAuthMode(t *testing.T) {
	noEnv := func(string) string { return "" }
	sshEnv := func(k string) string {
		if k == "SSH_CONNECTION" {
			return "1.2.3.4 1234 5.6.7.8 22"
		}
		return ""
	}
	linuxX11 := func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}

	cases := []struct {
		name      string
		req       string
		agent     bool
		goos      string
		env       func(string) string
		want      string
		wantError bool
	}{
		{"auto macOS desktop -> browser", "auto", false, "darwin", noEnv, AuthModeBrowser, false},
		{"empty windows desktop -> browser", "", false, "windows", noEnv, AuthModeBrowser, false},
		{"auto linux desktop -> browser", "auto", false, "linux", linuxX11, AuthModeBrowser, false},
		{"auto linux headless -> device-code", "auto", false, "linux", noEnv, AuthModeDeviceCode, false},
		{"auto ssh -> device-code", "auto", false, "darwin", sshEnv, AuthModeDeviceCode, false},
		{"auto agent -> device-code", "auto", true, "darwin", noEnv, AuthModeDeviceCode, false},
		{"explicit browser in agent -> browser", "browser", true, "linux", noEnv, AuthModeBrowser, false},
		{"explicit device-code on macOS -> device-code", "device-code", false, "darwin", noEnv, AuthModeDeviceCode, false},
		{"explicit device_code alias -> device-code", "device_code", false, "darwin", noEnv, AuthModeDeviceCode, false},
		{"invalid mode -> error", "magic", false, "darwin", noEnv, "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveAuthModeWithEnv(tc.req, tc.agent, tc.goos, tc.env)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthenticateBrowserPKCEHappyPath(t *testing.T) {
	var (
		capturedChallenge   string
		capturedRedirectURI string
		tokenCalled         bool
	)

	entraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tokenCalled = true
		if got := r.Form.Get("grant_type"); got != "authorization_code" {
			t.Errorf("grant_type = %q, want authorization_code", got)
		}
		if got := r.Form.Get("code"); got != "auth-code-xyz" {
			t.Errorf("code = %q, want auth-code-xyz", got)
		}
		if got := r.Form.Get("redirect_uri"); got != capturedRedirectURI {
			t.Errorf("redirect_uri = %q, want %q", got, capturedRedirectURI)
		}
		verifier := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		if gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:]); gotChallenge != capturedChallenge {
			t.Errorf("PKCE challenge mismatch: got %q, want %q", gotChallenge, capturedChallenge)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(TokenResponse{
			TokenType:    "Bearer",
			AccessToken:  "access-tok-browser",
			RefreshToken: "refresh-tok-browser",
			ExpiresIn:    3600,
		})
	}))
	defer entraSrv.Close()

	client := &AuthClient{
		LoginBaseURL: entraSrv.URL,
		ClientID:     AzureCLIClientID,
		HTTP:         entraSrv.Client(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tok, err := client.AuthenticateBrowser(ctx, BrowserAuthOptions{
		Tenant: "organizations",
		Scope:  ScopeARMUser,
		OpenBrowser: func(authURL string) error {
			parsed, err := url.Parse(authURL)
			if err != nil {
				return err
			}
			q := parsed.Query()
			capturedChallenge = q.Get("code_challenge")
			capturedRedirectURI = q.Get("redirect_uri")
			state := q.Get("state")

			if q.Get("code_challenge_method") != "S256" {
				t.Errorf("expected S256 challenge method, got %q", q.Get("code_challenge_method"))
			}
			if q.Get("prompt") != "select_account" {
				t.Errorf("expected prompt=select_account, got %q", q.Get("prompt"))
			}
			if !strings.HasPrefix(capturedRedirectURI, "http://localhost:") {
				t.Errorf("unexpected redirect_uri: %q", capturedRedirectURI)
			}

			// First send a mismatched-state CSRF probe; loopback server must reject with 400 and stay alive.
			go func() {
				badResp, err := http.Get(capturedRedirectURI + "/?code=evil&state=wrong-state")
				if err == nil {
					if badResp.StatusCode != http.StatusBadRequest {
						t.Errorf("expected 400 on state mismatch, got %d", badResp.StatusCode)
					}
					_ = badResp.Body.Close()
				}
				// Then deliver the legitimate callback.
				cbURL := capturedRedirectURI + "/?code=auth-code-xyz&state=" + url.QueryEscape(state)
				goodResp, err := http.Get(cbURL)
				if err != nil {
					t.Errorf("callback GET failed: %v", err)
					return
				}
				if goodResp.StatusCode != http.StatusOK {
					t.Errorf("expected 200 on valid callback, got %d", goodResp.StatusCode)
				}
				_ = goodResp.Body.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("AuthenticateBrowser failed: %v", err)
	}
	if !tokenCalled {
		t.Fatal("expected Entra token endpoint to be called")
	}
	if tok.AccessToken != "access-tok-browser" || tok.RefreshToken != "refresh-tok-browser" {
		t.Fatalf("unexpected token response: %+v", tok)
	}
}

func TestAuthenticateBrowserOAuthError(t *testing.T) {
	client := NewAuthClient(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := client.AuthenticateBrowser(ctx, BrowserAuthOptions{
		Tenant: "organizations",
		Scope:  ScopeARMUser,
		OpenBrowser: func(authURL string) error {
			parsed, err := url.Parse(authURL)
			if err != nil {
				return err
			}
			q := parsed.Query()
			go func() {
				cbURL := q.Get("redirect_uri") + "/?error=access_denied&error_description=User+cancelled&state=" + url.QueryEscape(q.Get("state"))
				resp, err := http.Get(cbURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("expected access_denied error, got: %v", err)
	}
}
