package azure

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	AuthModeAuto       = "auto"
	AuthModeBrowser    = "browser"
	AuthModeDeviceCode = "device-code"
)

// ResolveAuthMode resolves the effective Entra interactive authentication mode.
// In "auto" mode, local desktop sessions default to standard OAuth 2.0 Authorization Code + PKCE
// browser sign-in (works even when Entra Conditional Access blocks Device Code Flow), while
// headless/SSH sessions and --agent mode default to Device Code Flow unless --auth browser is explicit.
func ResolveAuthMode(requested string, agentMode bool) (string, error) {
	return resolveAuthModeWithEnv(requested, agentMode, runtime.GOOS, os.Getenv)
}

func resolveAuthModeWithEnv(requested string, agentMode bool, goos string, getenv func(string) string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(requested))
	switch mode {
	case "", AuthModeAuto:
		if agentMode {
			return AuthModeDeviceCode, nil
		}
		if hasLocalBrowser(goos, getenv) {
			return AuthModeBrowser, nil
		}
		return AuthModeDeviceCode, nil
	case AuthModeBrowser:
		return AuthModeBrowser, nil
	case AuthModeDeviceCode, "device_code":
		return AuthModeDeviceCode, nil
	default:
		return "", fmt.Errorf("--auth must be 'auto', 'browser', or 'device-code' (got %q)", requested)
	}
}

func hasLocalBrowser(goos string, getenv func(string) string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_CLIENT") != "" || getenv("SSH_TTY") != "" {
		return false
	}
	switch goos {
	case "darwin", "windows":
		return true
	default:
		return getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
	}
}

// BrowserAuthInfo is passed to OnReady once the local loopback listener is bound and
// the authorization URL is ready to open.
type BrowserAuthInfo struct {
	AuthURL        string
	RedirectURI    string
	BrowserOpened  bool
	BrowserOpenErr error
}

// BrowserAuthOptions configures standard interactive browser OAuth 2.0 + PKCE sign-in.
type BrowserAuthOptions struct {
	Tenant      string
	Scope       string
	NoBrowser   bool
	OpenBrowser func(url string) error
	OnReady     func(BrowserAuthInfo)
}

type browserCallbackResult struct {
	code             string
	errCode          string
	errDescription   string
}

// AuthenticateBrowser executes RFC 8252 OAuth 2.0 Authorization Code Grant with PKCE (S256)
// over an ephemeral 127.0.0.1 loopback callback server (`http://localhost:<port>`).
// Works with Entra Conditional Access policies that block Device Code Flow, Passkeys, FIDO2, and SSO.
func (a *AuthClient) AuthenticateBrowser(ctx context.Context, opts BrowserAuthOptions) (*TokenResponse, error) {
	authority := strings.TrimSpace(opts.Tenant)
	if authority == "" {
		authority = "organizations"
	}

	codeVerifier, codeChallenge, err := generatePKCE()
	if err != nil {
		return nil, fmt.Errorf("generate PKCE verifier: %w", err)
	}
	state, err := generateRandomBase64URL(24)
	if err != nil {
		return nil, fmt.Errorf("generate OAuth state: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind localhost OAuth callback port: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("unexpected non-TCP listener address")
	}
	// Entra ID's first-party Azure CLI public client permits `http://localhost:<any-port>` per RFC 8252.
	redirectURI := fmt.Sprintf("http://localhost:%d", tcpAddr.Port)

	params := url.Values{}
	params.Set("client_id", a.clientID())
	params.Set("response_type", "code")
	params.Set("redirect_uri", redirectURI)
	params.Set("response_mode", "query")
	params.Set("scope", opts.Scope)
	params.Set("state", state)
	params.Set("code_challenge", codeChallenge)
	params.Set("code_challenge_method", "S256")
	params.Set("prompt", "select_account")

	authURL := fmt.Sprintf("%s/%s/oauth2/v2.0/authorize?%s", a.baseURL(), url.PathEscape(authority), params.Encode())

	resultCh := make(chan browserCallbackResult, 1)
	var once sync.Once
	deliver := func(r browserCallbackResult) {
		once.Do(func() {
			resultCh <- r
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Never cache OAuth callback responses or leak authorization code/state via Referer.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		q := r.URL.Query()
		gotState := q.Get("state")
		if gotState == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, renderCallbackHTML(false, "Invalid or mismatched OAuth state parameter.", "OAuth state 校验失败，请返回终端重试。"))
			return
		}
		if errCode := strings.TrimSpace(q.Get("error")); errCode != "" {
			errDesc := strings.TrimSpace(q.Get("error_description"))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			msg := errCode
			if errDesc != "" {
				msg = errCode + ": " + strings.SplitN(errDesc, "\r\n", 2)[0]
			}
			_, _ = io.WriteString(w, renderCallbackHTML(false, msg, "浏览器授权未完成，请查看终端错误信息。"))
			deliver(browserCallbackResult{errCode: errCode, errDescription: errDesc})
			return
		}
		code := strings.TrimSpace(q.Get("code"))
		if code == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, renderCallbackHTML(false, "Missing authorization code in callback.", "回调缺少授权码，请返回终端重试。"))
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, renderCallbackHTML(true, "Sign-in complete. You can close this tab and return to your terminal.", "Rax CLI 浏览器授权成功，您可以关闭此标签页并返回终端。"))
		deliver(browserCallbackResult{code: code})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	var openErr error
	opened := false
	if !opts.NoBrowser {
		opener := opts.OpenBrowser
		if opener == nil {
			opener = openSystemBrowser
		}
		if err := opener(authURL); err != nil {
			openErr = err
		} else {
			opened = true
		}
	}
	if opts.OnReady != nil {
		opts.OnReady(BrowserAuthInfo{
			AuthURL:        authURL,
			RedirectURI:    redirectURI,
			BrowserOpened:  opened,
			BrowserOpenErr: openErr,
		})
	}

	var cb browserCallbackResult
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("browser sign-in canceled or timed out: %w", ctx.Err())
	case cb = <-resultCh:
	}

	if cb.errCode != "" {
		if cb.errDescription != "" {
			firstLine := strings.SplitN(cb.errDescription, "\r\n", 2)[0]
			return nil, fmt.Errorf("browser sign-in failed (%s): %s", cb.errCode, firstLine)
		}
		return nil, fmt.Errorf("browser sign-in failed: %s", cb.errCode)
	}

	return a.exchangeAuthorizationCode(ctx, authority, cb.code, redirectURI, codeVerifier, opts.Scope)
}

func (a *AuthClient) exchangeAuthorizationCode(ctx context.Context, authority, code, redirectURI, codeVerifier, scope string) (*TokenResponse, error) {
	endpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/token", a.baseURL(), url.PathEscape(authority))
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", a.clientID())
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)
	if strings.TrimSpace(scope) != "" {
		form.Set("scope", scope)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authorization code token exchange failed (HTTP %d): %s", resp.StatusCode, extractOAuthErr(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("decode authorization code token: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("entra returned empty access_token from authorization code exchange")
	}
	return &tok, nil
}

func generatePKCE() (verifier, challenge string, err error) {
	verifier, err = generateRandomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func generateRandomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func openSystemBrowser(targetURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "login.microsoftonline.com") {
		return fmt.Errorf("refusing to open non-Entra browser URL")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", parsed.String())
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", parsed.String())
	default:
		cmd = exec.Command("xdg-open", parsed.String())
	}
	return cmd.Start()
}

func renderCallbackHTML(ok bool, enMsg, zhMsg string) string {
	title := "Rax CLI — Sign-in Complete"
	accent := "#0f766e"
	badge := "✓ Authorized"
	if !ok {
		title = "Rax CLI — Sign-in Failed"
		accent = "#b91c1c"
		badge = "✕ Sign-in Failed"
	}
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}
.card{max-width:460px;width:100%%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px;box-shadow:0 10px 28px rgba(15,23,42,.06)}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;color:%s;background:%s18;margin-bottom:12px}
h1{margin:0 0 10px;font-size:18px;font-weight:650}
p{margin:0 0 8px;font-size:14px;line-height:1.55;color:#475569;word-break:break-word}
</style>
</head>
<body>
<div class="card">
  <div class="badge">%s</div>
  <h1>Rax CLI</h1>
  <p>%s</p>
  <p>%s</p>
</div>
</body>
</html>`,
		html.EscapeString(title),
		accent,
		accent,
		html.EscapeString(badge),
		html.EscapeString(zhMsg),
		html.EscapeString(enMsg),
	)
}
