package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/larrykoo711/rax-cli/internal/i18n"
)

// App holds build metadata, display language, and I/O streams for the rax CLI.
type App struct {
	Version string
	Commit  string
	Date    string
	Lang    i18n.Lang
	Stdout  io.Writer
	Stderr  io.Writer
}

func (a App) t(en, zh string) string {
	return i18n.Pick(a.Lang, en, zh)
}

// Run dispatches top-level commands and returns a standardized process exit code.
func (a App) Run(ctx context.Context, args []string) int {
	langFlag, cleaned, err := i18n.ExtractLangFlag(args)
	if a.Lang == "" {
		a.Lang = i18n.Resolve(langFlag).Lang
	}
	if err != nil {
		fmt.Fprintf(a.Stderr, a.t("Error: %v\n", "错误：%v\n"), err)
		return ExitInvalidArg
	}
	args = cleaned

	if len(args) == 0 {
		a.printRootHelp()
		return ExitOK
	}

	switch args[0] {
	case "-h", "--help", "help":
		a.printRootHelp()
		return ExitOK
	case "-v", "--version", "version":
		return a.runVersion(args[1:])
	case "agent-info", "--schema":
		return a.runAgentInfo()
	case "doctor":
		return a.runDoctor(ctx, args[1:])
	case "azure":
		if code := a.checkVersionPolicy(ctx, args[1:]); code != ExitOK {
			return code
		}
		return a.runAzure(ctx, args[1:])
	case "logs":
		return a.runLogs(ctx, args[1:])
	case "upgrade", "update":
		return a.runUpgrade(ctx, args[1:])
	case "config":
		return a.runConfig(args[1:])
	case "lang", "language":
		return a.runLang(args[1:])
	default:
		fmt.Fprintf(a.Stderr, a.t("Error: unknown command %q\n\n", "错误：未知命令 %q\n\n"), args[0])
		a.printRootHelp()
		return ExitInvalidArg
	}
}

func (a App) printRootHelp() {
	fmt.Fprint(a.Stdout, a.t(
		`rax — Rax Cloud Channel Control-Tower CLI (zero Python / zero az CLI required)

Usage:
  rax <command> [flags]

Commands:
  azure onboard    Interactive Entra onboarding (browser OAuth+PKCE or Device Code; supports --agent NDJSON)
  azure ls         List local encrypted Rax bundles in ~/Downloads/rax-cli/ with readable tenant info
  azure verify     Validate encrypted Rax onboarding bundle envelope integrity
  logs             Inspect or package redacted local diagnostic logs (rax logs bundle --json)
  doctor           Preflight check of Microsoft Entra, Graph, and ARM connectivity
  lang             Show or switch CLI display language (zh / en / auto)
  config           Manage local CLI preferences (rax config lang [zh|en|auto])
  agent-info       Print machine-readable CLI contract & security rules for AI agent harnesses
  version          Print CLI version and build metadata
  upgrade          Check GitHub Releases and upgrade rax to the latest version

Global Flags:
  --lang <zh|en|auto>   Override display language for this run (default: auto-detect system locale)

Run 'rax <command> --help' for details on any command.
`,
		`rax — Rax 多云渠道控制台命令行工具（零 Python / 零 az CLI 依赖）

用法：
  rax <命令> [参数]

命令列表：
  azure onboard    通过 Microsoft Entra 浏览器授权或设备码接入 Azure 账号（支持 --agent NDJSON 输出）
  azure ls         列出 ~/Downloads/rax-cli/ 下的加密凭据包及对应账号名/域名/邮箱/订阅数
  azure verify     校验加密凭据包（*.rax.enc.json）结构与完整性
  logs             查看或打包脱敏后的本地诊断日志（rax logs bundle --json）
  doctor           检测 Microsoft Entra、Graph 与 Azure ARM 网络连通性
  lang             查看或切换 CLI 显示语言（zh / en / auto）
  config           管理本地 CLI 偏好设置（rax config lang [zh|en|auto]）
  agent-info       输出供 AI Agent 调用的机器可读协议与安全规范
  version          打印 CLI 版本与构建信息
  upgrade          检查 GitHub Releases 并自动升级 rax 至最新版本

全局参数：
  --lang <zh|en|auto>   临时覆盖本次运行的显示语言（默认自动识别当前设备系统语言）

运行 'rax <命令> --help' 查看具体命令的参数说明。
`,
	))
}

func (a App) runVersion(args []string) int {
	asJSON := false
	for _, arg := range args {
		if arg == "--json" || arg == "--agent" {
			asJSON = true
		}
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]string{
			"version": strings.TrimPrefix(a.Version, "v"),
			"commit":  a.Commit,
			"date":    a.Date,
			"os":      runtime.GOOS,
			"arch":    runtime.GOARCH,
			"lang":    string(a.Lang),
		})
		return ExitOK
	}
	ver := strings.TrimPrefix(a.Version, "v")
	fmt.Fprintf(a.Stdout, "rax %s (%s, %s, %s/%s)\n", ver, a.Commit, a.Date, runtime.GOOS, runtime.GOARCH)
	return ExitOK
}
