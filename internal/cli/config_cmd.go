package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/larrykoo711/rax-cli/internal/i18n"
)

func (a App) runConfig(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(a.Stdout, a.t(
			`Usage:
  rax config lang [zh|en|auto] [--json]

Subcommands:
  lang    Show or switch the CLI display language (default: auto-detect system locale)

Examples:
  rax config lang          Show current language & source
  rax config lang zh       Switch CLI display language to Chinese
  rax config lang en       Switch CLI display language to English
  rax config lang auto     Follow system/device language automatically
`,
			`用法：
  rax config lang [zh|en|auto] [--json]

子命令：
  lang    查看或切换 CLI 显示语言（默认自动识别当前设备系统语言）

示例：
  rax config lang          查看当前语言与来源
  rax config lang zh       切换 CLI 显示语言为中文
  rax config lang en       切换 CLI 显示语言为英文
  rax config lang auto     恢复自动识别系统语言
`,
		))
		return ExitOK
	}

	switch args[0] {
	case "lang", "language":
		return a.runLang(args[1:])
	default:
		fmt.Fprintf(a.Stderr, a.t("Error: unknown config subcommand %q\n", "错误：未知 config 子命令 %q\n"), args[0])
		return ExitInvalidArg
	}
}

func (a App) runLang(args []string) int {
	asJSON := os.Getenv("RAX_AGENT") == "1"
	var target string
	for _, arg := range args {
		switch arg {
		case "-h", "--help", "help":
			fmt.Fprint(a.Stdout, a.t(
				`Usage:
  rax lang [zh|en|auto] [--json]

Show or change the CLI display language. Without arguments, displays the active language and source.
Supported values: zh (Chinese), en (English), auto (follow device/system locale).
You can also override a single run via --lang <zh|en|auto> or RAX_LANG=<zh|en|auto>.
`,
				`用法：
  rax lang [zh|en|auto] [--json]

查看或切换 CLI 显示语言。不带参数时显示当前生效语言及来源。
支持取值：zh（中文）、en（英文）、auto（跟随系统/设备语言）。
也可通过 --lang <zh|en|auto> 或环境变量 RAX_LANG=<zh|en|auto> 临时覆盖单次运行。
`,
			))
			return ExitOK
		case "--json", "--agent":
			asJSON = true
		default:
			if strings.HasPrefix(arg, "-") {
				fmt.Fprintf(a.Stderr, a.t("Error: unknown flag %q\n", "错误：未知参数 %q\n"), arg)
				return ExitInvalidArg
			}
			if target == "" {
				target = arg
			}
		}
	}

	if target != "" {
		norm, ok := i18n.NormalizePreference(target)
		if !ok {
			if asJSON {
				_ = json.NewEncoder(a.Stdout).Encode(agentError{
					OK:    false,
					Code:  "INVALID_ARGUMENT",
					Error: fmt.Sprintf("unsupported language %q (expected en, zh, or auto)", target),
				})
			} else {
				fmt.Fprintf(a.Stderr, a.t(
					"Error: unsupported language %q (expected en, zh, or auto)\n",
					"错误：不支持的语言 %q（可选值：zh、en、auto）\n",
				), target)
			}
			return ExitInvalidArg
		}
		cfgPath, err := i18n.SavePreference(norm)
		if err != nil {
			fmt.Fprintf(a.Stderr, a.t("Error: save language config: %v\n", "错误：保存语言配置失败：%v\n"), err)
			return ExitError
		}
		res := i18n.Resolve("")
		a.Lang = res.Lang
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"ok":              true,
				"lang":            res.Lang,
				"source":          res.Source,
				"savedPreference": res.SavedPref,
				"configPath":      cfgPath,
			})
			return ExitOK
		}
		if norm == "auto" {
			fmt.Fprintf(a.Stdout, a.t(
				"Language preference set to auto (active: %s, detected from %s).\nConfig: %s\n",
				"已恢复自动识别系统语言（当前生效：%s，来源：%s）。\n配置文件：%s\n",
			), langDisplayName(a.Lang, res.Lang), sourceDisplayName(a.Lang, res.Source), cfgPath)
		} else {
			fmt.Fprintf(a.Stdout, a.t(
				"Language preference saved: %s.\nConfig: %s\n",
				"已切换显示语言为：%s。\n配置文件：%s\n",
			), langDisplayName(a.Lang, res.Lang), cfgPath)
		}
		return ExitOK
	}

	res := i18n.Resolve("")
	if a.Lang != "" {
		res.Lang = a.Lang
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"ok":              true,
			"lang":            res.Lang,
			"source":          res.Source,
			"savedPreference": res.SavedPref,
			"configPath":      res.ConfigPath,
		})
		return ExitOK
	}
	fmt.Fprintf(a.Stdout, a.t(
		"Active language:  %s (%s)\nSource:           %s\nSaved preference: %s\nConfig file:      %s\n\nSwitch with: rax lang zh | rax lang en | rax lang auto\n",
		"当前生效语言：%s（%s）\n语言来源：    %s\n已保存偏好：  %s\n配置文件：    %s\n\n切换命令：rax lang zh | rax lang en | rax lang auto\n",
	), langDisplayName(a.Lang, res.Lang), res.Lang, sourceDisplayName(a.Lang, res.Source), res.SavedPref, res.ConfigPath)
	return ExitOK
}

func langDisplayName(uiLang, target i18n.Lang) string {
	if uiLang == i18n.ZH {
		if target == i18n.ZH {
			return "中文"
		}
		return "英文"
	}
	if target == i18n.ZH {
		return "Chinese"
	}
	return "English"
}

func sourceDisplayName(uiLang i18n.Lang, src i18n.Source) string {
	if uiLang == i18n.ZH {
		switch src {
		case i18n.SourceFlag:
			return "命令行 --lang 参数"
		case i18n.SourceEnv:
			return "环境变量 RAX_LANG"
		case i18n.SourceConfig:
			return "用户配置"
		case i18n.SourceSystem:
			return "系统设备语言"
		default:
			return "默认回退"
		}
	}
	switch src {
	case i18n.SourceFlag:
		return "--lang flag"
	case i18n.SourceEnv:
		return "RAX_LANG environment variable"
	case i18n.SourceConfig:
		return "saved user config"
	case i18n.SourceSystem:
		return "system/device locale"
	default:
		return "default fallback"
	}
}
