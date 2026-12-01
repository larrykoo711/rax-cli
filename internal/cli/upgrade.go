package cli

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	releaseRepo         = "larrykoo711/rax-cli"
	releasePolicyAsset  = "release-policy.json"
	autoUpdateCheckTTL  = 6 * time.Hour
	autoUpdateCheckWait = 3 * time.Second
)

type upgradePolicyTier string

const (
	policyUpToDate  upgradePolicyTier = "up_to_date"
	policyRegular   upgradePolicyTier = "regular"
	policyMandatory upgradePolicyTier = "mandatory"
)

type releasePolicy struct {
	SchemaVersion       int    `json:"schemaVersion"`
	LatestVersion       string `json:"latestVersion"`
	MinSupportedVersion string `json:"minSupportedVersion"`
	UpgradePolicy       string `json:"upgradePolicy"`
	Reason              string `json:"reason,omitempty"`
	PublishedAt         string `json:"publishedAt,omitempty"`
}

type ghReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName string           `json:"tag_name"`
	HTMLURL string           `json:"html_url"`
	Assets  []ghReleaseAsset `json:"assets"`
	Policy  *releasePolicy   `json:"-"`
}

type updateCheckCache struct {
	CheckedAt           time.Time `json:"checkedAt"`
	LatestVersion       string    `json:"latestVersion"`
	MinSupportedVersion string    `json:"minSupportedVersion,omitempty"`
	UpgradePolicy       string    `json:"upgradePolicy,omitempty"`
	Reason              string    `json:"reason,omitempty"`
}

type upgradeDecision struct {
	Tier                upgradePolicyTier
	CurrentVersion      string
	LatestVersion       string
	MinSupportedVersion string
	Reason              string
}

// isNewerSemver returns true iff candidate > current (comparing dotted numeric versions).
func isNewerSemver(candidate, current string) bool {
	cParts := parseSemverParts(candidate)
	curParts := parseSemverParts(current)
	if len(cParts) == 0 || len(curParts) == 0 {
		return false
	}
	for i := 0; i < 3; i++ {
		if cParts[i] != curParts[i] {
			return cParts[i] > curParts[i]
		}
	}
	return false
}

func parseSemverParts(v string) []int {
	clean := strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if clean == "" || strings.EqualFold(clean, "dev") {
		return nil
	}
	if idx := strings.IndexAny(clean, "-+"); idx > 0 {
		clean = clean[:idx]
	}
	raw := strings.Split(clean, ".")
	parts := make([]int, 3)
	for i := 0; i < 3 && i < len(raw); i++ {
		n, err := strconv.Atoi(raw[i])
		if err != nil {
			return nil
		}
		parts[i] = n
	}
	return parts
}

// evaluateUpgradeDecision classifies the current binary against the latest release policy:
//   - mandatory: current < minSupportedVersion (even across multi-hop releases), OR the release
//     explicitly marks upgradePolicy == "mandatory" and latest > current.
//   - regular:   current >= minSupportedVersion and latest > current (non-blocking notice only).
//   - up_to_date: current >= latest and current >= minSupportedVersion.
func evaluateUpgradeDecision(current string, latest string, policy *releasePolicy) upgradeDecision {
	cur := strings.TrimPrefix(strings.TrimSpace(current), "v")
	lat := strings.TrimPrefix(strings.TrimSpace(latest), "v")
	var minVer, rawPolicy, reason string
	if policy != nil {
		if v := strings.TrimPrefix(strings.TrimSpace(policy.LatestVersion), "v"); v != "" && isNewerSemver(v, lat) {
			lat = v
		}
		minVer = strings.TrimPrefix(strings.TrimSpace(policy.MinSupportedVersion), "v")
		rawPolicy = strings.ToLower(strings.TrimSpace(policy.UpgradePolicy))
		reason = strings.TrimSpace(policy.Reason)
	}

	dec := upgradeDecision{
		Tier:                policyUpToDate,
		CurrentVersion:      cur,
		LatestVersion:       lat,
		MinSupportedVersion: minVer,
		Reason:              reason,
	}
	if cur == "" || strings.EqualFold(cur, "dev") {
		return dec
	}
	if minVer != "" && isNewerSemver(minVer, cur) {
		dec.Tier = policyMandatory
		return dec
	}
	if lat != "" && isNewerSemver(lat, cur) {
		if rawPolicy == "mandatory" {
			dec.Tier = policyMandatory
		} else {
			dec.Tier = policyRegular
		}
		return dec
	}
	return dec
}

func updateCachePath() string {
	base, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Join(base, "rax", "update-check.json")
}

func readUpdateCache(path string) *updateCheckCache {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c updateCheckCache
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	return &c
}

func writeUpdateCache(path string, latest string, policy *releasePolicy, now time.Time) {
	if path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	entry := updateCheckCache{
		CheckedAt:     now.UTC(),
		LatestVersion: strings.TrimPrefix(strings.TrimSpace(latest), "v"),
	}
	if policy != nil {
		entry.MinSupportedVersion = strings.TrimPrefix(strings.TrimSpace(policy.MinSupportedVersion), "v")
		entry.UpgradePolicy = strings.ToLower(strings.TrimSpace(policy.UpgradePolicy))
		entry.Reason = strings.TrimSpace(policy.Reason)
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, raw, 0o600)
}

func upgradeCommandHint() string {
	exePath, err := os.Executable()
	if err == nil {
		resolved, _ := filepath.EvalSymlinks(exePath)
		if resolved == "" {
			resolved = exePath
		}
		if isHomebrewPath(resolved) {
			return "brew update && brew upgrade larrykoo711/tap/rax"
		}
	}
	return "rax upgrade"
}

// checkVersionPolicy checks whether the current CLI version is still supported by the latest release:
//   - Regular release (compatible): prints a concise non-blocking upgrade hint and returns ExitOK.
//   - Mandatory release (current < minSupportedVersion): attempts an automatic in-place upgrade
//     (unless disabled); if that fails or is disabled, blocks execution with ExitUpgradeRequired.
func (a App) checkVersionPolicy(ctx context.Context, args []string) int {
	if os.Getenv("RAX_AUTO_UPDATED") == "1" || flag.Lookup("test.v") != nil {
		return ExitOK
	}
	current := strings.TrimPrefix(strings.TrimSpace(a.Version), "v")
	if current == "" || strings.EqualFold(current, "dev") {
		return ExitOK
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "help" {
			return ExitOK
		}
	}

	noAutoUpgrade := os.Getenv("RAX_NO_AUTO_UPDATE") == "1"
	agentMode := os.Getenv("RAX_AGENT") == "1"
	for _, arg := range args {
		if arg == "--no-auto-update" {
			noAutoUpgrade = true
		}
		if arg == "--agent" {
			agentMode = true
		}
	}

	now := time.Now().UTC()
	cachePath := updateCachePath()
	var rel *ghRelease
	var dec upgradeDecision

	if cached := readUpdateCache(cachePath); cached != nil && now.Sub(cached.CheckedAt) < autoUpdateCheckTTL {
		cachedPolicy := &releasePolicy{
			LatestVersion:       cached.LatestVersion,
			MinSupportedVersion: cached.MinSupportedVersion,
			UpgradePolicy:       cached.UpgradePolicy,
			Reason:              cached.Reason,
		}
		dec = evaluateUpgradeDecision(current, cached.LatestVersion, cachedPolicy)
		if dec.Tier == policyUpToDate {
			return ExitOK
		}
		if dec.Tier == policyRegular {
			a.emitRegularUpdateNotice(dec, agentMode)
			return ExitOK
		}
		// Mandatory cached decision: re-fetch live release metadata so we have fresh asset URLs.
	}

	checkCtx, cancel := context.WithTimeout(ctx, autoUpdateCheckWait)
	defer cancel()
	fetched, err := fetchLatestRelease(checkCtx, &http.Client{Timeout: autoUpdateCheckWait})
	if err != nil {
		// Offline or unreachable: fail open for unknown/regular, enforce if cache already proved mandatory.
		if dec.Tier == policyMandatory {
			a.emitMandatoryUpgradeBlocked(dec, agentMode, err)
			return ExitUpgradeRequired
		}
		return ExitOK
	}
	rel = fetched
	latest := strings.TrimPrefix(rel.TagName, "v")
	writeUpdateCache(cachePath, latest, rel.Policy, now)
	dec = evaluateUpgradeDecision(current, latest, rel.Policy)

	switch dec.Tier {
	case policyUpToDate:
		return ExitOK
	case policyRegular:
		a.emitRegularUpdateNotice(dec, agentMode)
		return ExitOK
	case policyMandatory:
		if noAutoUpgrade {
			a.emitMandatoryUpgradeBlocked(dec, agentMode, nil)
			return ExitUpgradeRequired
		}
		if !agentMode {
			fmt.Fprintf(
				a.Stderr,
				a.t(
					"[MANDATORY UPGRADE] rax %s is no longer supported (minimum required: %s). Upgrading to %s...\n",
					"【强制升级】当前 rax %s 已不再兼容（最低要求 %s），正在升级至 %s...\n",
				),
				dec.CurrentVersion,
				fallbackMinVersion(dec),
				dec.LatestVersion,
			)
		}
		upgradeCtx, upgradeCancel := context.WithTimeout(ctx, 60*time.Second)
		defer upgradeCancel()
		if err := a.performUpgrade(upgradeCtx, rel, true); err != nil {
			a.emitMandatoryUpgradeBlocked(dec, agentMode, err)
			return ExitUpgradeRequired
		}

		if agentMode {
			raw, _ := json.Marshal(map[string]any{
				"event":   "step",
				"step":    "0/5",
				"message": fmt.Sprintf("Mandatory upgrade completed: rax %s -> %s", dec.CurrentVersion, dec.LatestVersion),
			})
			_, _ = fmt.Fprintln(a.Stdout, string(raw))
		} else {
			fmt.Fprintf(a.Stderr, a.t("Upgraded rax to %s.\n", "已强制升级 rax 至 %s。\n"), dec.LatestVersion)
		}

		// Re-exec the upgraded binary transparently with the exact same arguments.
		exePath, err := os.Executable()
		if err != nil {
			return ExitOK
		}
		resolvedExe, _ := filepath.EvalSymlinks(exePath)
		if resolvedExe == "" {
			resolvedExe = exePath
		}
		reexecPath := resolvedExe
		if isHomebrewPath(resolvedExe) {
			if lp, err := exec.LookPath("rax"); err == nil && lp != "" {
				reexecPath = lp
			}
		}
		env := append(os.Environ(), "RAX_AUTO_UPDATED=1")
		_ = syscall.Exec(reexecPath, os.Args, env)
		return ExitOK
	}
	return ExitOK
}

func fallbackMinVersion(dec upgradeDecision) string {
	if dec.MinSupportedVersion != "" {
		return dec.MinSupportedVersion
	}
	return dec.LatestVersion
}

func (a App) emitRegularUpdateNotice(dec upgradeDecision, agentMode bool) {
	cmdHint := upgradeCommandHint()
	if agentMode {
		raw, _ := json.Marshal(map[string]any{
			"event":               "update_available",
			"mandatory":           false,
			"currentVersion":      dec.CurrentVersion,
			"latestVersion":       dec.LatestVersion,
			"minSupportedVersion": dec.MinSupportedVersion,
			"reason":              dec.Reason,
			"upgradeCommand":      cmdHint,
		})
		_, _ = fmt.Fprintln(a.Stdout, string(raw))
		return
	}
	fmt.Fprintf(
		a.Stderr,
		a.t(
			"Notice: rax %s is available (current %s, regular update). Run `%s` to upgrade.\n",
			"提示：发现 rax 新版本 %s -> %s（常规更新，不影响当前版本使用）。可运行 `%s` 升级。\n",
		),
		dec.CurrentVersion,
		dec.LatestVersion,
		cmdHint,
	)
}

func (a App) emitMandatoryUpgradeBlocked(dec upgradeDecision, agentMode bool, upgradeErr error) {
	cmdHint := upgradeCommandHint()
	minVer := fallbackMinVersion(dec)
	if agentMode {
		payload := map[string]any{
			"ok":                  false,
			"event":               "error",
			"code":                "UPGRADE_REQUIRED",
			"mandatory":           true,
			"currentVersion":      dec.CurrentVersion,
			"latestVersion":       dec.LatestVersion,
			"minSupportedVersion": minVer,
			"upgradeCommand":      cmdHint,
			"error": fmt.Sprintf(
				"rax %s is no longer supported (minimum required: %s; latest: %s)",
				dec.CurrentVersion,
				minVer,
				dec.LatestVersion,
			),
			"hint": fmt.Sprintf("Run `%s` and re-run this command.", cmdHint),
		}
		if dec.Reason != "" {
			payload["reason"] = dec.Reason
		}
		if upgradeErr != nil {
			payload["autoUpgradeError"] = upgradeErr.Error()
		}
		raw, _ := json.Marshal(payload)
		_, _ = fmt.Fprintln(a.Stdout, string(raw))
		return
	}

	fmt.Fprintf(
		a.Stderr,
		a.t(
			"\n[MANDATORY UPGRADE REQUIRED] rax %s is deprecated (minimum supported: %s, latest: %s).\n",
			"\n【必须强制升级】当前 rax %s 已淘汰（最低兼容版本：%s，最新版本：%s）。\n",
		),
		dec.CurrentVersion,
		minVer,
		dec.LatestVersion,
	)
	if dec.Reason != "" {
		fmt.Fprintf(a.Stderr, a.t("Reason: %s\n", "变更说明：%s\n"), dec.Reason)
	}
	if upgradeErr != nil {
		fmt.Fprintf(a.Stderr, a.t("Automatic upgrade failed: %v\n", "自动升级失败：%v\n"), upgradeErr)
	}
	fmt.Fprintf(a.Stderr, a.t("Please upgrade first:\n  %s\n", "请先执行升级后再运行：\n  %s\n"), cmdHint)
}

func (a App) runUpgrade(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("rax upgrade", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var checkOnly bool
	var asJSON bool
	fs.BoolVar(&checkOnly, "check", false, a.t("Only check if a newer version is available", "仅检查是否有新版本，不执行安装"))
	fs.BoolVar(&asJSON, "json", false, a.t("Output check result as JSON", "以 JSON 格式输出检查结果"))
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitInvalidArg
	}

	client := &http.Client{Timeout: 30 * time.Second}
	rel, err := fetchLatestRelease(ctx, client)
	if err != nil {
		fmt.Fprintf(a.Stderr, a.t("Error checking latest release: %v\n", "检查最新版本失败：%v\n"), err)
		return ExitError
	}

	current := strings.TrimPrefix(a.Version, "v")
	latest := strings.TrimPrefix(rel.TagName, "v")
	writeUpdateCache(updateCachePath(), latest, rel.Policy, time.Now().UTC())
	dec := evaluateUpgradeDecision(current, latest, rel.Policy)

	if checkOnly && asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"currentVersion":      dec.CurrentVersion,
			"latestVersion":       dec.LatestVersion,
			"minSupportedVersion": dec.MinSupportedVersion,
			"upgradePolicy":       string(dec.Tier),
			"mandatory":           dec.Tier == policyMandatory,
			"updateAvailable":     dec.Tier != policyUpToDate,
			"reason":              dec.Reason,
			"releaseUrl":          rel.HTMLURL,
			"upgradeCommand":      upgradeCommandHint(),
		})
		if dec.Tier == policyMandatory {
			return ExitUpgradeRequired
		}
		return ExitOK
	}

	if dec.Tier == policyUpToDate {
		fmt.Fprintf(a.Stdout, a.t("rax %s is already up to date.\n", "rax %s 已是最新版本。\n"), current)
		return ExitOK
	}

	policyLabel := a.t("regular update", "常规升级（旧版本仍兼容）")
	if dec.Tier == policyMandatory {
		policyLabel = a.t("MANDATORY upgrade", "强制升级（当前版本已淘汰）")
	}
	fmt.Fprintf(
		a.Stdout,
		a.t("New version available: %s -> %s [%s] (%s)\n", "发现新版本：%s -> %s【%s】（%s）\n"),
		current,
		latest,
		policyLabel,
		rel.HTMLURL,
	)
	if dec.Reason != "" {
		fmt.Fprintf(a.Stdout, a.t("Notes: %s\n", "说明：%s\n"), dec.Reason)
	}
	if checkOnly {
		if dec.Tier == policyMandatory {
			return ExitUpgradeRequired
		}
		return ExitOK
	}

	if err := a.performUpgrade(ctx, rel, false); err != nil {
		fmt.Fprintf(a.Stderr, a.t("Error upgrading rax: %v\n", "升级 rax 失败：%v\n"), err)
		return ExitError
	}

	fmt.Fprintf(a.Stdout, a.t("Upgraded rax to %s.\n", "已将 rax 升级至 %s。\n"), latest)
	return ExitOK
}

func (a App) performUpgrade(ctx context.Context, rel *ghRelease, quiet bool) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current binary: %w", err)
	}
	resolvedExe, _ := filepath.EvalSymlinks(exePath)
	if resolvedExe == "" {
		resolvedExe = exePath
	}

	if isHomebrewPath(resolvedExe) {
		brewBin, err := exec.LookPath("brew")
		if err != nil {
			return errors.New("Homebrew binary not found in PATH")
		}
		brewEnv := filterEnv(os.Environ(), "HOMEBREW_NO_AUTO_UPDATE")
		brewEnv = append(brewEnv, "HOMEBREW_NO_ENV_HINTS=1")
		// Refresh local tap index first so stale formula caches never fail with outdated SHAs.
		upd := exec.CommandContext(ctx, brewBin, "update", "--quiet")
		upd.Env = brewEnv
		_ = upd.Run()

		cmd := exec.CommandContext(ctx, brewBin, "upgrade", "larrykoo711/tap/rax")
		cmd.Env = brewEnv
		if !quiet {
			cmd.Stdout = a.Stderr
			cmd.Stderr = a.Stderr
		}
		return cmd.Run()
	}

	client := &http.Client{Timeout: 30 * time.Second}
	assetName := fmt.Sprintf("rax-%s-%s-%s.tar.gz", rel.TagName, runtime.GOOS, runtime.GOARCH)
	var tarballURL, checksumsURL string
	for _, asset := range rel.Assets {
		if asset.Name == assetName {
			tarballURL = asset.BrowserDownloadURL
		}
		if asset.Name == "checksums.txt" {
			checksumsURL = asset.BrowserDownloadURL
		}
	}
	if tarballURL == "" || checksumsURL == "" {
		return fmt.Errorf("release %s is missing asset %s or checksums.txt", rel.TagName, assetName)
	}
	if err := validateReleaseAssetURL(tarballURL); err != nil {
		return err
	}
	if err := validateReleaseAssetURL(checksumsURL); err != nil {
		return err
	}

	if !quiet {
		fmt.Fprintf(a.Stderr, a.t("Downloading %s...\n", "正在下载 %s...\n"), assetName)
	}
	tarBytes, err := downloadBytes(ctx, client, tarballURL)
	if err != nil {
		return fmt.Errorf("download tarball: %w", err)
	}
	checksumBytes, err := downloadBytes(ctx, client, checksumsURL)
	if err != nil {
		return fmt.Errorf("download checksums: %w", err)
	}

	expectedHex, err := findChecksum(checksumBytes, assetName)
	if err != nil {
		return fmt.Errorf("verify checksum: %w", err)
	}
	actualSum := sha256.Sum256(tarBytes)
	actualHex := hex.EncodeToString(actualSum[:])
	if !strings.EqualFold(actualHex, expectedHex) {
		return fmt.Errorf("SHA-256 mismatch (expected %s, got %s)", expectedHex, actualHex)
	}

	binBytes, err := extractBinaryFromTarGz(tarBytes, "rax")
	if err != nil {
		return fmt.Errorf("extract binary: %w", err)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(resolvedExe), ".rax-upgrade-*")
	if err != nil {
		return fmt.Errorf("create temp binary in %s: %w", filepath.Dir(resolvedExe), err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o755); err != nil {
		cleanupTmp()
		return fmt.Errorf("chmod upgraded binary in %s: %w", filepath.Dir(resolvedExe), err)
	}
	if _, err := tmpFile.Write(binBytes); err != nil {
		cleanupTmp()
		return fmt.Errorf("write upgraded binary in %s: %w", filepath.Dir(resolvedExe), err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close upgraded binary in %s: %w", filepath.Dir(resolvedExe), err)
	}
	if err := os.Rename(tmpPath, resolvedExe); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace binary: %w", err)
	}
	return nil
}

func filterEnv(environ []string, dropKey string) []string {
	prefix := dropKey + "="
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

func validateReleaseAssetURL(raw string) error {
	if !strings.HasPrefix(raw, "https://github.com/") {
		return fmt.Errorf("refused release asset URL outside https://github.com/: %q", raw)
	}
	return nil
}

func isHomebrewPath(p string) bool {
	return strings.Contains(p, "/Cellar/") || strings.Contains(p, "/homebrew/") || strings.Contains(p, "/linuxbrew/")
}

// buildReleaseFromTag constructs deterministic GitHub Release asset URLs for a resolved tag.
func buildReleaseFromTag(tag string) *ghRelease {
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s", releaseRepo, tag)
	assets := []ghReleaseAsset{
		{Name: "checksums.txt", BrowserDownloadURL: base + "/checksums.txt"},
		{Name: releasePolicyAsset, BrowserDownloadURL: base + "/" + releasePolicyAsset},
	}
	for _, plat := range []string{"darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64"} {
		name := fmt.Sprintf("rax-%s-%s.tar.gz", tag, plat)
		assets = append(assets, ghReleaseAsset{
			Name:               name,
			BrowserDownloadURL: base + "/" + name,
		})
	}
	return &ghRelease{
		TagName: tag,
		HTMLURL: fmt.Sprintf("https://github.com/%s/releases/tag/%s", releaseRepo, tag),
		Assets:  assets,
	}
}

// parseTagFromRedirectURL extracts "vX.Y.Z" from a GitHub /releases/tag/<tag> redirect target.
func parseTagFromRedirectURL(location string) string {
	idx := strings.Index(location, "/releases/tag/")
	if idx < 0 {
		return ""
	}
	tag := location[idx+len("/releases/tag/"):]
	if q := strings.IndexAny(tag, "?#/"); q >= 0 {
		tag = tag[:q]
	}
	return strings.TrimSpace(tag)
}

// fetchLatestRelease resolves the latest release tag via GitHub's rate-limit-free
// /releases/latest 302 redirect (falling back to the REST API only if needed),
// and fetches the optional release-policy.json compatibility manifest.
func fetchLatestRelease(ctx context.Context, client *http.Client) (*ghRelease, error) {
	rel, err := fetchLatestReleaseViaRedirect(ctx, client)
	if err != nil {
		rel, err = fetchLatestReleaseViaAPI(ctx, client)
		if err != nil {
			return nil, err
		}
	}
	rel.Policy = fetchReleasePolicy(ctx, client, rel.TagName)
	return rel, nil
}

func fetchLatestReleaseViaRedirect(ctx context.Context, baseClient *http.Client) (*ghRelease, error) {
	noFollow := &http.Client{
		Transport: baseClient.Transport,
		Timeout:   baseClient.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	url := fmt.Sprintf("https://github.com/%s/releases/latest", releaseRepo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rax-cli")
	resp, err := noFollow.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("unexpected status %d from releases/latest", resp.StatusCode)
	}
	tag := parseTagFromRedirectURL(resp.Header.Get("Location"))
	if tag == "" {
		return nil, errors.New("missing tag in releases/latest redirect")
	}
	return buildReleaseFromTag(tag), nil
}

func fetchLatestReleaseViaAPI(ctx context.Context, client *http.Client) (*ghRelease, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", releaseRepo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "rax-cli")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" {
		return nil, errors.New("empty release tag")
	}
	return &rel, nil
}

// fetchReleasePolicy downloads release-policy.json from the release assets if present.
// Older releases without a policy manifest return nil (treated as a regular non-breaking update).
func fetchReleasePolicy(ctx context.Context, client *http.Client, tag string) *releasePolicy {
	policyURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", releaseRepo, tag, releasePolicyAsset)
	if err := validateReleaseAssetURL(policyURL); err != nil {
		return nil
	}
	raw, err := downloadBytes(ctx, client, policyURL)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var p releasePolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil
	}
	return &p
}

func downloadBytes(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rax-cli")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 50<<20))
}

func findChecksum(raw []byte, filename string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == filename {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("checksum entry for %s not found", filename)
}

func extractBinaryFromTarGz(raw []byte, target string) ([]byte, error) {
	gz, err := gzip.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(hdr.Name) == target && hdr.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 50<<20))
		}
	}
	return nil, fmt.Errorf("binary %q not found in archive", target)
}
