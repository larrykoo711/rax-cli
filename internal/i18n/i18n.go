package i18n

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Lang represents a supported CLI display language.
type Lang string

const (
	EN Lang = "en"
	ZH Lang = "zh"
)

// Source describes where the active display language was resolved from.
type Source string

const (
	SourceFlag   Source = "flag"
	SourceEnv    Source = "env"
	SourceConfig Source = "config"
	SourceSystem Source = "system"
	SourceDefault Source = "default"
)

// Resolution holds the effective language together with its provenance.
type Resolution struct {
	Lang       Lang   `json:"lang"`
	Source     Source `json:"source"`
	SavedPref  string `json:"savedPreference"` // "auto" | "en" | "zh"
	ConfigPath string `json:"configPath"`
}

type userConfig struct {
	Lang string `json:"lang,omitempty"`
}

// Parse normalizes a language identifier into EN or ZH.
// Accepts values like "en", "en-US", "en_US.UTF-8", "zh", "zh-CN", "zh_Hans_CN.UTF-8".
func Parse(raw string) (Lang, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "c" || s == "posix" || strings.HasPrefix(s, "c.") || s == "auto" {
		return "", false
	}
	if s == "zh" || strings.HasPrefix(s, "zh-") || strings.HasPrefix(s, "zh_") || strings.HasPrefix(s, "zh.") {
		return ZH, true
	}
	if s == "en" || strings.HasPrefix(s, "en-") || strings.HasPrefix(s, "en_") || strings.HasPrefix(s, "en.") {
		return EN, true
	}
	return "", false
}

// NormalizePreference validates a saved preference ("en", "zh", or "auto").
func NormalizePreference(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "auto" || s == "system" || s == "default" {
		return "auto", true
	}
	if lang, ok := Parse(s); ok {
		return string(lang), true
	}
	return "", false
}

// ConfigPath returns the canonical path to the local rax-cli user config file.
func ConfigPath() string {
	if custom := strings.TrimSpace(os.Getenv("RAX_CONFIG_DIR")); custom != "" {
		return filepath.Join(custom, "config.json")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "rax", "config.json")
	}
	if base, err := os.UserConfigDir(); err == nil && strings.TrimSpace(base) != "" {
		return filepath.Join(base, "rax", "config.json")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".config", "rax", "config.json")
	}
	return filepath.Join(os.TempDir(), "rax-config.json")
}

// LoadSavedPreference reads the persisted language preference ("en", "zh", or "auto").
func LoadSavedPreference() string {
	raw, err := os.ReadFile(ConfigPath())
	if err != nil {
		return "auto"
	}
	var cfg userConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "auto"
	}
	if pref, ok := NormalizePreference(cfg.Lang); ok {
		return pref
	}
	return "auto"
}

// SavePreference persists "en", "zh", or "auto" into the user config file (chmod 0600).
func SavePreference(pref string) (string, error) {
	norm, ok := NormalizePreference(pref)
	if !ok {
		return "", fmt.Errorf("unsupported language %q (expected en, zh, or auto)", pref)
	}
	path := ConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	cfg := userConfig{}
	if existing, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(existing, &cfg)
	}
	cfg.Lang = norm
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	_ = os.Chmod(path, 0o600)
	return path, nil
}

// DetectSystemLang inspects POSIX locale environment variables (and macOS system defaults as fallback).
func DetectSystemLang() (Lang, bool) {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			continue
		}
		if lang, ok := Parse(val); ok {
			return lang, true
		}
		// Any other explicit non-C locale (e.g. ja_JP, fr_FR) falls back cleanly to English.
		lower := strings.ToLower(val)
		if lower != "c" && lower != "posix" && !strings.HasPrefix(lower, "c.") {
			return EN, true
		}
	}
	if runtime.GOOS == "darwin" {
		if lang, ok := detectMacOSLang(); ok {
			return lang, true
		}
	}
	return "", false
}

func detectMacOSLang() (Lang, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLanguages").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.Trim(strings.TrimSpace(line), `",() `)
			if trimmed == "" {
				continue
			}
			if lang, ok := Parse(trimmed); ok {
				return lang, true
			}
			// First concrete non-zh language means user prefers non-Chinese -> EN.
			return EN, true
		}
	}
	outLoc, err := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLocale").Output()
	if err == nil {
		if lang, ok := Parse(string(outLoc)); ok {
			return lang, true
		}
	}
	return "", false
}

// Resolve determines the active CLI language using priority:
// 1) --lang flag override (unless "auto")
// 2) RAX_LANG environment variable (unless "auto")
// 3) Saved user preference in config.json (unless "auto")
// 4) System/device locale (LC_ALL / LC_MESSAGES / LANG / macOS AppleLanguages)
// 5) Fallback to English (EN).
func Resolve(flagOverride string) Resolution {
	cfgPath := ConfigPath()
	saved := LoadSavedPreference()

	if f := strings.TrimSpace(flagOverride); f != "" {
		if lang, ok := Parse(f); ok {
			return Resolution{Lang: lang, Source: SourceFlag, SavedPref: saved, ConfigPath: cfgPath}
		}
		if strings.EqualFold(f, "auto") {
			if sysLang, ok := DetectSystemLang(); ok {
				return Resolution{Lang: sysLang, Source: SourceSystem, SavedPref: saved, ConfigPath: cfgPath}
			}
			return Resolution{Lang: EN, Source: SourceDefault, SavedPref: saved, ConfigPath: cfgPath}
		}
	}

	if envVal := strings.TrimSpace(os.Getenv("RAX_LANG")); envVal != "" {
		if lang, ok := Parse(envVal); ok {
			return Resolution{Lang: lang, Source: SourceEnv, SavedPref: saved, ConfigPath: cfgPath}
		}
		if strings.EqualFold(envVal, "auto") {
			if sysLang, ok := DetectSystemLang(); ok {
				return Resolution{Lang: sysLang, Source: SourceSystem, SavedPref: saved, ConfigPath: cfgPath}
			}
			return Resolution{Lang: EN, Source: SourceDefault, SavedPref: saved, ConfigPath: cfgPath}
		}
	}

	if saved != "auto" {
		if lang, ok := Parse(saved); ok {
			return Resolution{Lang: lang, Source: SourceConfig, SavedPref: saved, ConfigPath: cfgPath}
		}
	}

	if sysLang, ok := DetectSystemLang(); ok {
		return Resolution{Lang: sysLang, Source: SourceSystem, SavedPref: saved, ConfigPath: cfgPath}
	}
	return Resolution{Lang: EN, Source: SourceDefault, SavedPref: saved, ConfigPath: cfgPath}
}

// Pick returns zh when lang is ZH, otherwise en.
func Pick(lang Lang, en, zh string) string {
	if lang == ZH {
		return zh
	}
	return en
}

// ExtractLangFlag scans CLI args for `--lang <val>` or `--lang=<val>` anywhere before `--`,
// returning the flag value and cleaned args without `--lang`.
func ExtractLangFlag(args []string) (langFlag string, cleaned []string, err error) {
	cleaned = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			cleaned = append(cleaned, args[i:]...)
			break
		}
		if arg == "--lang" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("flag --lang requires a value (en, zh, or auto)")
			}
			langFlag = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(arg, "--lang=") {
			langFlag = strings.TrimPrefix(arg, "--lang=")
			continue
		}
		cleaned = append(cleaned, arg)
	}
	if strings.TrimSpace(langFlag) != "" {
		if _, ok := NormalizePreference(langFlag); !ok {
			return "", nil, fmt.Errorf("invalid --lang value %q (expected en, zh, or auto)", langFlag)
		}
	}
	return langFlag, cleaned, nil
}
