package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestBilingualHelpAndLangSwitching(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("RAX_CONFIG_DIR", cfgDir)
	t.Setenv("RAX_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "")

	// Auto-detected Chinese help has zero mixed English boilerplate headings.
	var out, errBuf bytes.Buffer
	app := App{Version: "0.8.0", Commit: "test", Date: "2026-11-29", Stdout: &out, Stderr: &errBuf}
	if code := app.Run(context.Background(), []string{"--help"}); code != ExitOK {
		t.Fatalf("help exit %d", code)
	}
	if !strings.Contains(out.String(), "命令列表：") || strings.Contains(out.String(), "Commands:") {
		t.Fatalf("expected pure Chinese help under zh_CN locale, got:\n%s", out.String())
	}

	// Switch persisted preference to English via `rax lang en`.
	out.Reset()
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"lang", "en"}); code != ExitOK {
		t.Fatalf("lang en exit %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Language preference saved: English") {
		t.Fatalf("expected English confirmation, got:\n%s", out.String())
	}

	// Subsequent dry-run renders strictly in English (no Chinese console breadcrumbs).
	out.Reset()
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"azure", "onboard"}); code != ExitOK {
		t.Fatalf("dry-run exit %d", code)
	}
	if !strings.Contains(out.String(), "Dry-run plan") || strings.Contains(out.String(), "租户与订阅") || strings.Contains(out.String(), "预演计划") {
		t.Fatalf("expected pure English dry-run output, got:\n%s", out.String())
	}

	// One-shot --lang zh override works in any arg position.
	out.Reset()
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"azure", "onboard", "--lang", "zh"}); code != ExitOK {
		t.Fatalf("dry-run --lang zh exit %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "预演计划") || strings.Contains(out.String(), "Dry-run plan") {
		t.Fatalf("expected pure Chinese dry-run output with --lang zh, got:\n%s", out.String())
	}
}
