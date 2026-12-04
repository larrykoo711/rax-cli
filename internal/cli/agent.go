package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/larrykoo711/rax-cli/internal/azure"
	"github.com/larrykoo711/rax-cli/internal/i18n"
)

// Exit codes standardized for AI agent harnesses.
const (
	ExitOK              = 0
	ExitError           = 1
	ExitInvalidArg      = 2
	ExitAuthFailed      = 3
	ExitPermission      = 4
	ExitUpgradeRequired = 5
)

type agentError struct {
	OK            bool   `json:"ok"`
	Event         string `json:"event,omitempty"`
	Code          string `json:"code"`
	Error         string `json:"error"`
	Hint          string `json:"hint,omitempty"`
	Step          string `json:"step,omitempty"`
	Completed     int    `json:"completed,omitempty"`
	Total         int    `json:"total,omitempty"`
	Pending       int    `json:"pending,omitempty"`
	SecretCreated *bool  `json:"secretCreated,omitempty"`
	Resumable     bool   `json:"resumable,omitempty"`
	TimeoutKind   string `json:"timeoutKind,omitempty"`
	LogFile       string `json:"logFile,omitempty"`
}

func classifyAzureError(err error, lang i18n.Lang) (exitCode int, code string, hint string) {
	if err == nil {
		return ExitOK, "", ""
	}
	t := func(en, zh string) string { return i18n.Pick(lang, en, zh) }
	var failErr *azure.OnboardFailureError
	if errors.As(err, &failErr) {
		switch failErr.TimeoutKind {
		case "device_code":
			return ExitAuthFailed, "DEVICE_CODE_EXPIRED", t(
				"Browser sign-in timed out before completing Device Code auth. Re-run the command to get a fresh code.",
				"浏览器登录在设备码有效期内未完成。请重新运行命令获取新的设备码。",
			)
		case "request":
			return ExitError, "ARM_REQUEST_TIMEOUT", t(
				"An Azure ARM request timed out after bounded retries. Re-running the exact same command safely resumes idempotently without duplicating roles. Run `rax logs bundle --json` to package diagnostics.",
				"Azure ARM 请求在重试后仍超时。直接重跑同一命令可安全幂等续跑且不会重复绑定角色；可运行 `rax logs bundle --json` 导出脱敏诊断报告。",
			)
		case "overall":
			return ExitError, "OPERATION_TIMEOUT", t(
				"Overall --timeout deadline was exceeded (try --timeout 30m for 50+ subscriptions). Re-running safely resumes idempotently. Run `rax logs bundle --json` to package diagnostics.",
				"超出整体 --timeout 截止时间（50 个以上订阅建议传入 --timeout 30m）。直接重跑可安全幂等续跑；可运行 `rax logs bundle --json` 导出脱敏诊断报告。",
			)
		}
	}
	if errors.Is(err, context.Canceled) {
		return ExitError, "CANCELLED", t(
			"Operation was cancelled by the caller. Re-running the same command safely resumes idempotently.",
			"操作已被中断取消。重跑同一命令可安全幂等续跑。",
		)
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "device code") || strings.Contains(msg, "tenant mismatch") || strings.Contains(msg, "declined") || strings.Contains(msg, "expired") || strings.Contains(msg, "token"):
		return ExitAuthFailed, "AUTH_FAILED", t(
			"Re-run the command and complete Microsoft Entra Device Code sign-in in a browser logged into the target Azure tenant.",
			"请重新运行命令，并在已登录目标 Azure 租户的浏览器中完成 Microsoft Entra 设备码认证。",
		)
	case strings.Contains(msg, "http 403") || strings.Contains(msg, "authorizationfailed") || strings.Contains(msg, "forbidden") || strings.Contains(msg, "insufficient"):
		return ExitPermission, "PERMISSION_DENIED", t(
			"The signed-in Azure account needs Application Administrator (or App creation) in Entra ID and Owner / User Access Administrator on the target subscriptions.",
			"当前登录的 Azure 账号需要在 Entra ID 中具备应用创建权限（如 Application Administrator），并在目标订阅上具备 Owner 或 User Access Administrator 权限。",
		)
	default:
		return ExitError, "EXECUTION_FAILED", t(
			"Re-running the exact same command safely resumes idempotently. Run `rax logs bundle --json` to collect redacted diagnostics for the Rax team.",
			"直接重跑同一命令可安全幂等续跑；如需排查请运行 `rax logs bundle --json` 生成脱敏诊断报告发给 Rax 团队。",
		)
	}
}

// runAgentInfo prints a self-describing machine-readable contract for AI agent harnesses.
func (a App) runAgentInfo() int {
	doc := map[string]any{
		"name":    "rax",
		"version": strings.TrimPrefix(a.Version, "v"),
		"os":      runtime.GOOS,
		"arch":    runtime.GOARCH,
		"runtimeDependencies": map[string]bool{
			"python":   false,
			"nodejs":   false,
			"azureCli": false,
		},
		"defaultOutputDir": "~/Downloads/rax-cli",
		"bundleEncryption": "RSA-OAEP-256+A256GCM (sealed with Rax platform public key; zero plaintext clientSecret on disk)",
		"securityRules": []string{
			"Onboarding ALWAYS writes an RSA-OAEP-256+AES-256-GCM sealed bundle to ~/Downloads/rax-cli/rax-<account>-<local-timestamp>.rax.enc.json; plaintext clientSecret export is disabled and never touches disk.",
			"Do NOT pass a generic --output filename (such as azure-*.rax.enc.json); omit --output so rax automatically embeds the tenant display name, domain slug, and local timestamp into the filename.",
			"Only the Rax Console server can decrypt the sealed bundle. After onboarding succeeds, report the saved file path and subscription list so the user can upload it in Rax Console.",
			"RBAC is strictly least-privilege: --freeze-role custom (default: 4 ARM read roles + minimal Foundry freeze/unfreeze custom role with explicit deny on delete/listKeys/regenerateKey/dataActions) or --freeze-role none (absolute zero-write ARM read-only). Broad built-in Contributor roles are never assigned.",
			"OAuth tokens (browser PKCE or device code) stay strictly in process memory; zero files are written to ~/.azure.",
		},
		"exitCodes": map[string]int{
			"ok":                ExitOK,
			"error":             ExitError,
			"invalid_argument":  ExitInvalidArg,
			"auth_failed":       ExitAuthFailed,
			"permission_denied": ExitPermission,
			"upgrade_required":  ExitUpgradeRequired,
		},
		"commands": []map[string]any{
			{
				"command":         "rax azure onboard",
				"purpose":         "Native Entra onboarding (supports standard browser OAuth 2.0 + PKCE via --auth browser and Device Code via --auth device-code): auto-detects tenant domain slug & admin email, discovers enabled subscriptions, provisions single-tenant SP + unified least-privilege RBAC with bounded concurrency & idempotent retries, self-verifies in memory, and writes an encrypted bundle to ~/Downloads/rax-cli/.",
				"agentInvocation": "rax azure onboard --secret-days <7|30|90|180|365> --agent --apply",
				"agentProtocol": map[string]any{
					"format":             "NDJSON on stdout (one JSON object per line, flushed immediately)",
					"events":             []string{"step", "browser_auth", "device_code", "progress", "retry", "done", "error"},
					"actionOnDeviceCode": "Relay verificationUri and userCode to the human immediately and wait for the process to finish. Official Microsoft Entra device login URLs include https://login.microsoft.com/device, https://microsoft.com/devicelogin, https://www.microsoft.com/devicelogin, and https://login.microsoftonline.com/common/oauth2/deviceauth; userCode is typically 8-9 uppercase alphanumeric characters (optional hyphen).",
					"allowedDeviceLoginUris": []string{
						"https://login.microsoft.com/device",
						"https://microsoft.com/devicelogin",
						"https://www.microsoft.com/devicelogin",
						"https://login.microsoftonline.com/common/oauth2/deviceauth",
					},
					"actionOnError":      "Run `rax logs bundle --json` to generate a redacted diagnostic report in ~/Downloads/rax-cli/ and share its path with the human. Re-running onboard is safely idempotent.",
				},
			},
			{
				"command":         "rax logs bundle",
				"purpose":         "Collect recent redacted run logs and connectivity probes into a single secret-free diagnostic report in ~/Downloads/rax-cli/.",
				"agentInvocation": "rax logs bundle --json",
			},
			{
				"command":         "rax azure ls",
				"purpose":         "List encrypted *.rax.enc.json bundles in ~/Downloads/rax-cli/ with readable tenant display name, domain, authorized email, and subscription count.",
				"agentInvocation": "rax azure ls --json",
			},
			{
				"command":         "rax azure verify",
				"purpose":         "Validate RSA-OAEP-256+AES-256-GCM sealed bundle envelope integrity and metadata.",
				"agentInvocation": "rax azure verify --bundle ~/Downloads/rax-cli/<file>.rax.enc.json --json",
			},
			{
				"command":         "rax doctor",
				"purpose":         "Preflight check of OS/arch and HTTPS reachability to Microsoft Entra, Graph, and ARM endpoints.",
				"agentInvocation": "rax doctor --json",
			},
			{
				"command":         "rax upgrade",
				"purpose":         "Check or install latest release from GitHub Releases (auto-detects Homebrew).",
				"agentInvocation": "rax upgrade --check",
			},
			{
				"command":         "rax lang",
				"purpose":         "Show or switch CLI display language (zh / en / auto; defaults to system locale).",
				"agentInvocation": "rax lang --json",
			},
		},
	}
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
	return ExitOK
}

// runDoctor performs a fast non-destructive connectivity & environment preflight.
func (a App) runDoctor(ctx context.Context, args []string) int {
	asJSON := false
	for _, arg := range args {
		if arg == "--json" || arg == "--agent" {
			asJSON = true
		}
	}

	endpoints := []struct {
		Name string
		URL  string
	}{
		{"entra_login", "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"},
		{"microsoft_graph", "https://graph.microsoft.com/v1.0/$metadata"},
		{"azure_arm", "https://management.azure.com/metadata/endpoints?api-version=2022-09-01"},
	}

	client := &http.Client{Timeout: 8 * time.Second}
	type probeResult struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		OK        bool   `json:"ok"`
		Status    int    `json:"status,omitempty"`
		LatencyMs int64  `json:"latencyMs"`
		Error     string `json:"error,omitempty"`
	}

	results := make([]probeResult, 0, len(endpoints))
	allOK := true
	for _, ep := range endpoints {
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, ep.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			// Retry GET for endpoints that reject HEAD.
			reqGet, _ := http.NewRequestWithContext(ctx, http.MethodGet, ep.URL, nil)
			resp, err = client.Do(reqGet)
		}
		latency := time.Since(start).Milliseconds()
		if err != nil {
			allOK = false
			results = append(results, probeResult{Name: ep.Name, URL: ep.URL, OK: false, LatencyMs: latency, Error: err.Error()})
			continue
		}
		resp.Body.Close()
		ok := resp.StatusCode >= 200 && resp.StatusCode < 500
		if !ok {
			allOK = false
		}
		results = append(results, probeResult{Name: ep.Name, URL: ep.URL, OK: ok, Status: resp.StatusCode, LatencyMs: latency})
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"ok":      allOK,
			"version": strings.TrimPrefix(a.Version, "v"),
			"os":      runtime.GOOS,
			"arch":    runtime.GOARCH,
			"checks":  results,
		})
		if !allOK {
			return ExitError
		}
		return ExitOK
	}

	fmt.Fprintf(a.Stdout, a.t(
		"rax %s (%s/%s) preflight:\n",
		"rax %s（%s/%s）连通性预检：\n",
	), strings.TrimPrefix(a.Version, "v"), runtime.GOOS, runtime.GOARCH)
	for _, r := range results {
		status := a.t("OK", "正常")
		if !r.OK {
			status = a.t("FAIL", "失败")
		}
		fmt.Fprintf(a.Stdout, "  [%s] %-16s (%dms)", status, r.Name, r.LatencyMs)
		if r.Error != "" {
			fmt.Fprintf(a.Stdout, " — %s", r.Error)
		}
		fmt.Fprintln(a.Stdout)
	}
	if !allOK {
		return ExitError
	}
	return ExitOK
}
