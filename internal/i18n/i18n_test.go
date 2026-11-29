package i18n

import (
	"os"
	"testing"
)

func TestParseAndNormalizePreference(t *testing.T) {
	cases := []struct {
		in   string
		want Lang
		ok   bool
	}{
		{"zh", ZH, true},
		{"zh-CN", ZH, true},
		{"zh_CN.UTF-8", ZH, true},
		{"zh-Hans-CN", ZH, true},
		{"en", EN, true},
		{"en_US.UTF-8", EN, true},
		{"en-GB", EN, true},
		{"auto", "", false},
		{"C", "", false},
		{"POSIX", "", false},
		{"ja_JP.UTF-8", "", false},
	}
	for _, tc := range cases {
		got, ok := Parse(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	if pref, ok := NormalizePreference("zh-CN"); !ok || pref != "zh" {
		t.Fatalf("NormalizePreference(zh-CN) = (%q, %v)", pref, ok)
	}
	if pref, ok := NormalizePreference("auto"); !ok || pref != "auto" {
		t.Fatalf("NormalizePreference(auto) = (%q, %v)", pref, ok)
	}
	if _, ok := NormalizePreference("fr"); ok {
		t.Fatalf("expected unsupported preference 'fr' to fail")
	}
}

func TestResolvePriorityAndPersistence(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("RAX_CONFIG_DIR", cfgDir)
	t.Setenv("RAX_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "")

	// 1. System locale auto-detection
	res := Resolve("")
	if res.Lang != ZH || res.Source != SourceSystem {
		t.Fatalf("expected system zh, got %+v", res)
	}

	// 2. Saved config overrides system locale
	p, err := SavePreference("en")
	if err != nil {
		t.Fatalf("SavePreference: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected chmod 0600 config file, got err=%v perm=%o", err, info.Mode().Perm())
	}
	res = Resolve("")
	if res.Lang != EN || res.Source != SourceConfig || res.SavedPref != "en" {
		t.Fatalf("expected config en, got %+v", res)
	}

	// 3. RAX_LANG env overrides config
	t.Setenv("RAX_LANG", "zh")
	res = Resolve("")
	if res.Lang != ZH || res.Source != SourceEnv {
		t.Fatalf("expected env zh, got %+v", res)
	}

	// 4. --lang flag overrides RAX_LANG env
	res = Resolve("en")
	if res.Lang != EN || res.Source != SourceFlag {
		t.Fatalf("expected flag en, got %+v", res)
	}

	// 5. Resetting saved preference to auto restores system detection
	t.Setenv("RAX_LANG", "")
	if _, err := SavePreference("auto"); err != nil {
		t.Fatalf("SavePreference(auto): %v", err)
	}
	res = Resolve("")
	if res.Lang != ZH || res.Source != SourceSystem || res.SavedPref != "auto" {
		t.Fatalf("expected auto->system zh, got %+v", res)
	}
}

func TestExtractLangFlag(t *testing.T) {
	lang, cleaned, err := ExtractLangFlag([]string{"azure", "onboard", "--lang", "zh", "--apply"})
	if err != nil || lang != "zh" || len(cleaned) != 3 || cleaned[0] != "azure" || cleaned[2] != "--apply" {
		t.Fatalf("unexpected extract result: lang=%q cleaned=%v err=%v", lang, cleaned, err)
	}

	lang, cleaned, err = ExtractLangFlag([]string{"--lang=en", "doctor"})
	if err != nil || lang != "en" || len(cleaned) != 1 || cleaned[0] != "doctor" {
		t.Fatalf("unexpected equals extract result: lang=%q cleaned=%v err=%v", lang, cleaned, err)
	}

	if _, _, err := ExtractLangFlag([]string{"--lang", "fr"}); err == nil {
		t.Fatalf("expected invalid --lang value error")
	}
}
