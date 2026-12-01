package cli

import (
	"path/filepath"
	"testing"
	"time"
)

func TestIsNewerSemver(t *testing.T) {
	cases := []struct {
		cand string
		cur  string
		want bool
	}{
		{"0.4.0", "0.3.0", true},
		{"v0.10.0", "0.4.0", true},
		{"1.0.0", "0.9.9", true},
		{"0.4.0", "0.4.0", false},
		{"0.3.0", "0.4.0", false},
		{"0.4.0", "dev", false},
		{"", "0.4.0", false},
	}
	for _, tc := range cases {
		if got := isNewerSemver(tc.cand, tc.cur); got != tc.want {
			t.Errorf("isNewerSemver(%q, %q) = %v, want %v", tc.cand, tc.cur, got, tc.want)
		}
	}
}

func TestEvaluateUpgradeDecision(t *testing.T) {
	cases := []struct {
		name    string
		current string
		latest  string
		policy  *releasePolicy
		want    upgradePolicyTier
	}{
		{
			name:    "up to date",
			current: "0.8.1",
			latest:  "0.8.1",
			policy:  &releasePolicy{LatestVersion: "0.8.1", MinSupportedVersion: "0.8.0", UpgradePolicy: "regular"},
			want:    policyUpToDate,
		},
		{
			name:    "regular compatible update yields non-blocking hint",
			current: "0.8.0",
			latest:  "0.8.1",
			policy:  &releasePolicy{LatestVersion: "0.8.1", MinSupportedVersion: "0.8.0", UpgradePolicy: "regular"},
			want:    policyRegular,
		},
		{
			name:    "below minSupportedVersion triggers mandatory upgrade even if latest is regular",
			current: "0.8.0",
			latest:  "0.9.1",
			policy:  &releasePolicy{LatestVersion: "0.9.1", MinSupportedVersion: "0.9.0", UpgradePolicy: "regular"},
			want:    policyMandatory,
		},
		{
			name:    "explicit mandatory policy on newer release triggers mandatory upgrade",
			current: "0.8.1",
			latest:  "0.9.0",
			policy:  &releasePolicy{LatestVersion: "0.9.0", MinSupportedVersion: "0.9.0", UpgradePolicy: "mandatory"},
			want:    policyMandatory,
		},
		{
			name:    "missing policy manifest defaults safely to regular notice",
			current: "0.7.0",
			latest:  "0.8.0",
			policy:  nil,
			want:    policyRegular,
		},
		{
			name:    "dev builds never block",
			current: "dev",
			latest:  "0.9.0",
			policy:  &releasePolicy{LatestVersion: "0.9.0", MinSupportedVersion: "0.9.0", UpgradePolicy: "mandatory"},
			want:    policyUpToDate,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateUpgradeDecision(tc.current, tc.latest, tc.policy)
			if got.Tier != tc.want {
				t.Fatalf("evaluateUpgradeDecision(%q, %q, %+v) = %q, want %q", tc.current, tc.latest, tc.policy, got.Tier, tc.want)
			}
		})
	}
}

func TestParseTagFromRedirectURL(t *testing.T) {
	if got := parseTagFromRedirectURL("https://github.com/larrykoo711/rax-cli/releases/tag/v0.8.1"); got != "v0.8.1" {
		t.Fatalf("got %q, want v0.8.1", got)
	}
	if got := parseTagFromRedirectURL("https://github.com/larrykoo711/rax-cli/releases/tag/v0.9.0?ref=latest"); got != "v0.9.0" {
		t.Fatalf("got %q, want v0.9.0", got)
	}
	if got := parseTagFromRedirectURL("https://github.com/larrykoo711/rax-cli/releases"); got != "" {
		t.Fatalf("expected empty tag, got %q", got)
	}
}

func TestUpdateCacheRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rax", "update-check.json")
	now := time.Date(2026, 12, 1, 3, 30, 0, 0, time.UTC)
	pol := &releasePolicy{
		LatestVersion:       "0.9.0",
		MinSupportedVersion: "0.9.0",
		UpgradePolicy:       "mandatory",
		Reason:              "Sealed bundle key rotation",
	}
	writeUpdateCache(p, "0.9.0", pol, now)
	c := readUpdateCache(p)
	if c == nil || c.LatestVersion != "0.9.0" || c.MinSupportedVersion != "0.9.0" || c.UpgradePolicy != "mandatory" || c.Reason != pol.Reason || !c.CheckedAt.Equal(now) {
		t.Fatalf("unexpected cache content: %+v", c)
	}
}

func TestValidateReleaseAssetURL(t *testing.T) {
	if err := validateReleaseAssetURL("https://github.com/larrykoo711/rax-cli/releases/download/v0.8.1/checksums.txt"); err != nil {
		t.Fatalf("expected github.com HTTPS URL to be accepted, got: %v", err)
	}
	for _, bad := range []string{
		"http://github.com/larrykoo711/rax-cli/releases/download/v0.8.1/checksums.txt",
		"https://evil.example.com/rax.tar.gz",
		"https://github.com.evil.com/rax.tar.gz",
		"",
	} {
		if err := validateReleaseAssetURL(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}
