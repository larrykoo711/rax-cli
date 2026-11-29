package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/larrykoo711/rax-cli/internal/azure"
	"github.com/larrykoo711/rax-cli/internal/i18n"
)

func (a App) runAzure(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(a.Stdout, a.t(
			`Usage:
  rax azure <subcommand> [flags]

Subcommands:
  onboard    Run native Entra Device Code onboarding and save an encrypted bundle to ~/Downloads/rax-cli/
  verify     Validate a sealed bundle envelope or verify live SP ARM + Monitor connectivity
`,
			`用法：
  rax azure <子命令> [参数]

子命令：
  onboard    通过 Entra 设备码交互式接入 Azure 账号，并将加密凭据包保存至 ~/Downloads/rax-cli/
  verify     校验加密凭据包结构，或在线验证 Service Principal 的 ARM 与 Monitor 连通性
`,
		))
		return ExitOK
	}

	switch args[0] {
	case "onboard":
		return a.runAzureOnboard(ctx, args[1:])
	case "verify":
		return a.runAzureVerify(ctx, args[1:])
	default:
		fmt.Fprintf(a.Stderr, a.t("Error: unknown azure subcommand %q\n", "错误：未知 azure 子命令 %q\n"), args[0])
		return ExitInvalidArg
	}
}

func (a App) runAzureOnboard(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("rax azure onboard", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		tenantID    string
		slug        string
		subsCSV     string
		freezeRole  string
		secretDays  int
		apply       bool
		outputPath  string
		plainOutput bool
		sealKeyPath string
		asJSON      bool
		agentMode   bool
		timeout     time.Duration
	)

	fs.StringVar(&tenantID, "tenant", "", a.t(
		"Optional Azure Entra Tenant ID (auto-detected after Device Code sign-in if omitted)",
		"可选的 Azure Entra 租户 ID（留空时在设备码登录后自动识别）",
	))
	fs.StringVar(&slug, "slug", "", a.t(
		"Optional short tenant slug (auto-derived from tenant *.onmicrosoft.com domain if omitted)",
		"可选的租户短标识（留空时从租户 *.onmicrosoft.com 域名自动推导）",
	))
	fs.StringVar(&subsCSV, "subscriptions", "", a.t(
		"Optional comma-separated Subscription IDs (auto-discovers all enabled subscriptions if omitted)",
		"可选的逗号分隔订阅 ID 列表（留空时自动扫描全部启用订阅）",
	))
	fs.StringVar(&freezeRole, "freeze-role", "custom", a.t(
		"Freeze role mode: 'custom' (least-privilege default) or 'builtin'",
		"冻结角色模式：'custom'（默认最小权限自定义角色）或 'builtin'",
	))
	fs.IntVar(&secretDays, "secret-days", 365, a.t(
		"Client secret validity in days (7-730)",
		"客户端密钥有效期天数（7-730）",
	))
	fs.BoolVar(&apply, "apply", false, a.t(
		"Execute live Entra & ARM provisioning (omit for dry-run preview)",
		"执行真实的 Entra 与 ARM 授权配置（不传则为 dry-run 预演）",
	))
	fs.StringVar(&outputPath, "output", "", a.t(
		"Optional output file or directory (defaults to ~/Downloads/rax-cli/rax-<slug>-<timestamp>.rax.enc.json)",
		"可选的输出文件或目录路径（默认保存至 ~/Downloads/rax-cli/rax-<slug>-<timestamp>.rax.enc.json）",
	))
	fs.BoolVar(&plainOutput, "plain", false, a.t(
		"Write legacy unencrypted bundle JSON instead of RSA-OAEP+AES-256-GCM sealed bundle (debug only)",
		"写入旧版明文凭据包而非 RSA-OAEP+AES-256-GCM 加密包（仅调试使用）",
	))
	fs.StringVar(&sealKeyPath, "seal-key", "", a.t(
		"Optional path to a custom SPKI RSA public key PEM for sealing",
		"可选的自定义 SPKI RSA 公钥 PEM 路径（用于密封加密）",
	))
	fs.BoolVar(&asJSON, "json", false, a.t(
		"Print structured JSON summary to stdout",
		"以结构化 JSON 格式输出摘要到 stdout",
	))
	fs.BoolVar(&agentMode, "agent", os.Getenv("RAX_AGENT") == "1", a.t(
		"Emit line-flushed NDJSON progress & device_code events for AI agents",
		"输出按行刷新的 NDJSON 进度与 device_code 事件（供 AI Agent 调用）",
	))
	fs.DurationVar(&timeout, "timeout", 30*time.Minute, a.t(
		"Overall operation timeout including Device Code sign-in",
		"整体操作超时时间（包含设备码浏览器登录等待）",
	))

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitInvalidArg
	}

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	writeNDJSON := func(v any) {
		raw, err := json.Marshal(v)
		if err == nil {
			_, _ = fmt.Fprintln(a.Stdout, string(raw))
		}
	}

	if secretDays < 7 || secretDays > 730 {
		if agentMode || asJSON {
			writeNDJSON(agentError{
				OK:    false,
				Event: "error",
				Code:  "INVALID_ARGUMENT",
				Error: fmt.Sprintf("--secret-days must be between 7 and 730 (got %d)", secretDays),
				Hint:  "Use a valid secret lifetime such as --secret-days 365",
			})
		} else {
			fmt.Fprintf(a.Stderr, a.t(
				"Error: --secret-days must be between 7 and 730 (got %d)\n",
				"错误：--secret-days 必须在 7 到 730 天之间（当前传入 %d）\n",
			), secretDays)
		}
		return ExitInvalidArg
	}

	var customPubPEM string
	if strings.TrimSpace(sealKeyPath) != "" {
		rawKey, err := os.ReadFile(strings.TrimSpace(sealKeyPath))
		if err != nil {
			if agentMode || asJSON {
				writeNDJSON(agentError{OK: false, Event: "error", Code: "INVALID_ARGUMENT", Error: fmt.Sprintf("read --seal-key: %v", err)})
			} else {
				fmt.Fprintf(a.Stderr, a.t("Error: read --seal-key: %v\n", "错误：读取 --seal-key 失败：%v\n"), err)
			}
			return ExitInvalidArg
		}
		customPubPEM = string(rawKey)
	}

	var subs []string
	for _, part := range strings.Split(subsCSV, ",") {
		if s := strings.TrimSpace(part); s != "" {
			subs = append(subs, s)
		}
	}

	var recorder *RunRecorder
	if apply {
		recorder = a.StartRunRecorder("azure onboard")
	}

	var logWriter io.Writer = a.Stderr
	onEvent := func(ev azure.OnboardEvent) {
		if recorder != nil {
			level := "info"
			if ev.Event == "retry" {
				level = "warn"
			}
			msg := ev.Message
			if ev.Event == "device_code" {
				msg = "Device code issued (code redacted)"
			}
			recorder.Record(LogEntry{
				Level:             level,
				Event:             ev.Event,
				Step:              ev.Step,
				Completed:         ev.Completed,
				Total:             ev.Total,
				Attempt:           ev.Attempt,
				MaxAttempts:       ev.MaxAttempts,
				Reason:            ev.Reason,
				RetryAfterSeconds: ev.RetryAfterSeconds,
				Message:           msg,
			})
		}
		if agentMode {
			writeNDJSON(ev)
		}
	}
	if agentMode {
		// In --agent mode, keep stdout strictly NDJSON and silence human stderr noise.
		logWriter = io.Discard
	}

	onboarder := azure.NewOnboarder()
	summary, err := onboarder.Run(ctx, azure.OnboardOptions{
		TenantID:         tenantID,
		Slug:             slug,
		Subscriptions:    subs,
		FreezeRoleMode:   freezeRole,
		SecretDays:       secretDays,
		Apply:            apply,
		OutputPath:       outputPath,
		PlainOutput:      plainOutput,
		SealPublicKeyPEM: customPubPEM,
		Log:              logWriter,
		Lang:             a.Lang,
		OnEvent:          onEvent,
	})
	if err != nil {
		exitCode, code, hintEN := classifyAzureError(err, i18n.EN)
		_, _, hintLocal := classifyAzureError(err, a.Lang)
		var (
			step          string
			completed     int
			total         int
			pending       int
			secretCreated *bool
			resumable     bool
			timeoutKind   string
		)
		var failErr *azure.OnboardFailureError
		if errors.As(err, &failErr) {
			step = failErr.Step
			completed = failErr.Completed
			total = failErr.Total
			pending = failErr.Pending
			sc := failErr.SecretCreated
			secretCreated = &sc
			resumable = failErr.Resumable
			timeoutKind = failErr.TimeoutKind
		}
		recorder.Finish(exitCode, code, timeoutKind, err.Error(), completed, total, pending, secretCreated)
		if agentMode || asJSON {
			writeNDJSON(agentError{
				OK:            false,
				Event:         "error",
				Code:          code,
				Error:         err.Error(),
				Hint:          hintEN,
				Step:          step,
				Completed:     completed,
				Total:         total,
				Pending:       pending,
				SecretCreated: secretCreated,
				Resumable:     resumable,
				TimeoutKind:   timeoutKind,
				LogFile:       recorder.Path(),
			})
		} else {
			fmt.Fprintf(a.Stderr, a.t("Error: %v\nHint:  %s\n", "错误：%v\n建议：%s\n"), err, hintLocal)
			if p := recorder.Path(); p != "" {
				fmt.Fprintf(a.Stderr, a.t(
					"Logs:  run `rax logs bundle` to export a redacted diagnostic report (raw log: %s)\n",
					"日志：运行 `rax logs bundle` 可导出脱敏诊断报告（本地日志：%s）\n",
				), p)
			}
		}
		return exitCode
	}
	scTrue := true
	recorder.Finish(ExitOK, "", "", fmt.Sprintf("Onboarded %d subscription(s)", len(summary.Subscriptions)), len(summary.Subscriptions), len(summary.Subscriptions), 0, &scTrue)

	if agentMode {
		nextStep := fmt.Sprintf(
			"Encrypted bundle saved to %s (only Rax Console can decrypt). Ask the user to import it in Rax Console -> Azure -> Tenants & Subscriptions -> Onboard Tenant (Step 2).",
			summary.OutputPath,
		)
		if !summary.Sealed {
			nextStep = fmt.Sprintf(
				"Plaintext bundle saved to %s. Do NOT read or print clientSecret; ask the user to upload it in Rax Console.",
				summary.OutputPath,
			)
		}
		writeNDJSON(map[string]any{
			"event":    "done",
			"summary":  summary,
			"nextStep": nextStep,
		})
		return ExitOK
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return ExitOK
	}

	if !summary.Applied {
		fmt.Fprint(a.Stdout, a.t("Dry-run plan (zero Azure writes):\n", "预演计划（Dry-run，不对 Azure 执行任何写入）：\n"))
		fmt.Fprintf(a.Stdout, a.t("  SP Name:       %s\n", "  服务主体名称：%s\n"), summary.AppName)
		fmt.Fprintf(a.Stdout, a.t("  Secret TTL:    %d days\n", "  密钥有效期：  %d 天\n"), secretDays)
		fmt.Fprintf(a.Stdout, a.t("  Freeze Role:   %s\n", "  冻结角色模式：%s\n"), summary.FreezeRoleMode)
		fmt.Fprintf(a.Stdout, a.t("  Roles / Sub:   %s\n", "  单订阅角色：  %s\n"), strings.Join(summary.RolesPerSub, ", "))
		fmt.Fprintf(a.Stdout, a.t("  Encryption:    %v (keyId=%s)\n", "  密封加密：    %v（keyId=%s）\n"), summary.Sealed, summary.KeyID)
		fmt.Fprintf(a.Stdout, a.t("  Output File:   %s\n", "  输出文件：    %s\n"), summary.OutputPath)
		if len(summary.Subscriptions) == 0 {
			fmt.Fprint(a.Stdout, a.t(
				"  Subscriptions: auto-discover all enabled subscriptions after Device Code login\n",
				"  目标订阅：    设备码登录后自动扫描全部启用订阅\n",
			))
		} else {
			fmt.Fprintf(a.Stdout, a.t("  Subscriptions: %d explicit\n", "  目标订阅：    已指定 %d 个\n"), len(summary.Subscriptions))
		}
		fmt.Fprint(a.Stdout, a.t("\nRe-run with --apply to execute.\n", "\n如需正式执行，请追加 --apply 参数重新运行。\n"))
		return ExitOK
	}

	fmt.Fprint(a.Stdout, a.t("\nAzure tenant onboarded successfully:\n", "\nAzure 租户接入授权已完成：\n"))
	fmt.Fprintf(a.Stdout, a.t("  Tenant ID:      %s\n", "  租户 ID：       %s\n"), summary.TenantID)
	if summary.TenantDomain != "" {
		fmt.Fprintf(a.Stdout, a.t("  Tenant Domain:  %s\n", "  租户域名：      %s\n"), summary.TenantDomain)
	}
	if summary.AuthorizedByEmail != "" {
		fmt.Fprintf(a.Stdout, a.t("  Authorized By:  %s\n", "  授权人邮箱：    %s\n"), summary.AuthorizedByEmail)
	}
	fmt.Fprintf(a.Stdout, a.t("  SP Name:        %s\n", "  服务主体名称：  %s\n"), summary.AppName)
	fmt.Fprintf(a.Stdout, a.t("  Client ID:      %s\n", "  Client ID：     %s\n"), summary.ClientID)
	if summary.Sealed {
		fmt.Fprintf(a.Stdout, a.t(
			"  Client Secret:  %s (RSA-OAEP+AES-256-GCM sealed; only Rax Console can decrypt)\n",
			"  客户端密钥：    %s（已使用 RSA-OAEP+AES-256-GCM 密封加密，仅 Rax 控制台可解密）\n",
		), summary.SecretMasked)
	} else {
		fmt.Fprintf(a.Stdout, a.t(
			"  Client Secret:  %s (stored only in bundle file)\n",
			"  客户端密钥：    %s（仅保存在本地凭据包文件中）\n",
		), summary.SecretMasked)
	}
	fmt.Fprintf(a.Stdout, a.t("  Secret Expires: %s\n", "  密钥到期时间：  %s\n"), summary.SecretExpiresAt)
	fmt.Fprintf(a.Stdout, a.t("  Self-Verified:  %v\n", "  内存自检结果：  %v\n"), summary.Verified)
	fmt.Fprintf(a.Stdout, a.t("  Subscriptions:  %d bound\n", "  已绑定订阅：    %d 个\n"), len(summary.Subscriptions))
	for _, s := range summary.Subscriptions {
		fmt.Fprintf(a.Stdout, "    - %s (%s)\n", s.Name, s.ID)
	}
	if summary.OutputPath != "" {
		if summary.Sealed {
			fmt.Fprintf(a.Stdout, a.t("\nEncrypted bundle saved to:\n  %s\n", "\n加密凭据包已保存至：\n  %s\n"), summary.OutputPath)
		} else {
			fmt.Fprintf(a.Stdout, a.t("\nBundle saved to:\n  %s\n", "\n凭据包已保存至：\n  %s\n"), summary.OutputPath)
		}
		fmt.Fprint(a.Stdout, a.t(
			"\nNext step: upload this file in Rax Console -> Azure -> Tenants & Subscriptions -> Onboard Tenant (Step 2)\n",
			"\n下一步：前往 Rax 控制台 -> Azure -> 租户与订阅 -> 接入租户（第 2 步）上传该文件\n",
		))
	}
	return ExitOK
}

func (a App) runAzureVerify(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("rax azure verify", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		bundlePath   string
		tenantID     string
		clientID     string
		clientSecret string
		asJSON       bool
	)

	fs.StringVar(&bundlePath, "bundle", "", a.t(
		"Path to a sealed (*.rax.enc.json) or legacy plaintext bundle file",
		"加密凭据包（*.rax.enc.json）或旧版明文凭据包文件路径",
	))
	fs.StringVar(&tenantID, "tenant", "", a.t("Azure Tenant ID (alternative to --bundle)", "Azure 租户 ID（不使用 --bundle 时传入）"))
	fs.StringVar(&clientID, "client-id", "", a.t("Service Principal Client ID", "Service Principal 的 Client ID"))
	fs.StringVar(&clientSecret, "client-secret", "", a.t("Service Principal Client Secret", "Service Principal 的客户端密钥"))
	fs.BoolVar(&asJSON, "json", os.Getenv("RAX_AGENT") == "1", a.t("Print JSON output", "以 JSON 格式输出结果"))

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitInvalidArg
	}

	if strings.TrimSpace(bundlePath) != "" {
		if sealedRes, isSealed, err := azure.InspectSealedBundle(bundlePath); isSealed {
			if err != nil {
				if asJSON {
					_ = json.NewEncoder(a.Stdout).Encode(agentError{OK: false, Code: "INVALID_BUNDLE", Error: err.Error()})
				} else {
					fmt.Fprintf(a.Stderr, a.t("Error: %v\n", "错误：%v\n"), err)
				}
				return ExitInvalidArg
			}
			if asJSON {
				enc := json.NewEncoder(a.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(sealedRes)
				return ExitOK
			}
			fmt.Fprint(a.Stdout, a.t("Sealed Rax bundle envelope verified:\n", "Rax 加密凭据包校验通过：\n"))
			fmt.Fprintf(a.Stdout, a.t("  Tenant ID:         %s\n", "  租户 ID：       %s\n"), sealedRes.TenantID)
			fmt.Fprintf(a.Stdout, a.t("  Client ID:         %s\n", "  Client ID：     %s\n"), sealedRes.ClientID)
			fmt.Fprintf(a.Stdout, a.t("  Encryption Key ID: %s (%s)\n", "  加密密钥 ID：   %s（%s）\n"), sealedRes.KeyID, azure.SealedBundleAlg)
			fmt.Fprintf(a.Stdout, a.t("  Onboard Verified:  %v\n", "  接入时已自检：  %v\n"), sealedRes.VerifiedAtOnboard)
			fmt.Fprintf(a.Stdout, a.t("  Subscriptions:     %d\n", "  包含订阅数：    %d\n"), len(sealedRes.Subscriptions))
			for _, s := range sealedRes.Subscriptions {
				fmt.Fprintf(a.Stdout, "    - %s (%s)\n", s.DisplayName, s.SubscriptionID)
			}
			fmt.Fprintf(a.Stdout, "\n%s\n", a.t(
				sealedRes.Note,
				"该凭据包已使用 Rax 平台公钥（RSA-OAEP-256+AES-256-GCM）加密，仅 Rax 控制台服务端可解密客户端密钥。",
			))
			return ExitOK
		}
	}

	var creds azure.VerifyCredentials
	if strings.TrimSpace(bundlePath) != "" {
		loaded, err := azure.LoadBundleCredentials(bundlePath)
		if err != nil {
			if asJSON {
				_ = json.NewEncoder(a.Stdout).Encode(agentError{OK: false, Code: "INVALID_BUNDLE", Error: err.Error()})
			} else {
				fmt.Fprintf(a.Stderr, a.t("Error: %v\n", "错误：%v\n"), err)
			}
			return ExitInvalidArg
		}
		creds = *loaded
	} else {
		creds = azure.VerifyCredentials{
			TenantID:     strings.TrimSpace(tenantID),
			ClientID:     strings.TrimSpace(clientID),
			ClientSecret: strings.TrimSpace(clientSecret),
		}
	}

	if creds.TenantID == "" || creds.ClientID == "" || creds.ClientSecret == "" {
		if asJSON {
			_ = json.NewEncoder(a.Stdout).Encode(agentError{
				OK:    false,
				Code:  "INVALID_ARGUMENT",
				Error: "provide --bundle <path> or --tenant / --client-id / --client-secret",
			})
		} else {
			fmt.Fprint(a.Stderr, a.t(
				"Error: provide --bundle <path> or --tenant / --client-id / --client-secret\n",
				"错误：请提供 --bundle <文件路径>，或同时提供 --tenant / --client-id / --client-secret\n",
			))
		}
		return ExitInvalidArg
	}

	onboarder := azure.NewOnboarder()
	res, err := onboarder.Verify(ctx, creds)
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil {
			code, _, _ := classifyAzureError(err, i18n.EN)
			return code
		}
		return ExitOK
	}

	if err != nil {
		fmt.Fprintf(a.Stderr, a.t("Verification failed: %v\n", "连通性验证失败：%v\n"), err)
		code, _, _ := classifyAzureError(err, a.Lang)
		return code
	}

	fmt.Fprint(a.Stdout, a.t("Service Principal verification passed:\n", "Service Principal 连通性验证通过：\n"))
	fmt.Fprintf(a.Stdout, a.t("  Tenant ID:          %s\n", "  租户 ID：         %s\n"), res.TenantID)
	fmt.Fprintf(a.Stdout, a.t("  Client ID:          %s\n", "  Client ID：       %s\n"), res.ClientID)
	fmt.Fprint(a.Stdout, a.t("  ARM Token:          OK\n", "  ARM 控制面令牌：  正常\n"))
	fmt.Fprint(a.Stdout, a.t("  Monitor Data Token: OK\n", "  Monitor 监控令牌：正常\n"))
	fmt.Fprintf(a.Stdout, a.t("  Visible Subs:       %d\n", "  可见订阅数：      %d\n"), len(res.Subscriptions))
	for _, s := range res.Subscriptions {
		fmt.Fprintf(a.Stdout, "    - %s (%s) [%s]\n", s.DisplayName, s.SubscriptionID, s.State)
	}
	return ExitOK
}
